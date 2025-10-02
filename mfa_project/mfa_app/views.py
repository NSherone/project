# views.py
import logging
from django.shortcuts import render
from django.contrib.auth import authenticate, get_user_model
from django.utils import timezone
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.permissions import IsAuthenticated, IsAdminUser
from dj_rest_auth.views import LoginView
from dj_rest_auth_mfa.totp.views import TOTPViewSet
from rest_framework_simplejwt.tokens import RefreshToken
from .models import MFAResetRequest, MFABackupCode, CustomUser,UserPassKey
from mfa.models import User_Keys
from django.http import HttpResponse
from django.db import transaction
from django.conf import settings
from fido2.server import Fido2Server
from fido2.webauthn import PublicKeyCredentialRpEntity, PublicKeyCredentialUserEntity
import base64
from fido2.utils import websafe_encode
from fido2 import cbor
import json
from fido2.webauthn import CollectedClientData, AttestationObject, AuthenticatorData

logger = logging.getLogger(__name__)
User = get_user_model()

RP_ID = getattr(settings,"WEBAUTHN_RP_ID",None)
RP_NAME = getattr(settings,"WEBAUTHN_AP_NAME","MFA_App")

rp = PublicKeyCredentialRpEntity(id=RP_ID,name=RP_NAME)
fido2_server = Fido2Server(rp)

def login_page(request):
    return render(request, "login.html")


def get_rotated_tokens_for_user(user):
    """Issue JWT refresh and access tokens."""
    refresh = RefreshToken.for_user(user)
    return {
        "refresh": str(refresh),
        "access": str(refresh.access_token),
    }
    
def b64url_to_bytes(val: str) -> bytes:
    if isinstance(val,str):
        val = val.encode("utf-8")
    rem = len(val)%4
    if rem:
        val+=b"="*(4-rem)
    return base64.urlsafe_b64decode(val)



class MFAProtectedLoginView(LoginView):
    """Login view with MFA support."""

    def post(self, request, *args, **kwargs):
        self.request = request
        self.serializer = self.get_serializer(data=request.data)
        self.serializer.is_valid(raise_exception=True)
        user = self.serializer.validated_data['user']

        first_login = user.last_login is None and not user.user_logged_in
        force_reprompt = self._check_force_mfa_reprompt(user)

        mfa_key = User_Keys.objects.filter(username=user.username, key_type="TOTP", enabled=True).first()
        unused_count = user.backup_codes.filter(used=False).count()
        tokens = get_rotated_tokens_for_user(user)

        if mfa_key:
            otp_required_response = self._handle_mfa(user, mfa_key, tokens, first_login, unused_count)
            if otp_required_response:
                return otp_required_response

        self._complete_login(user, mfa_key, request)

        return Response({
            "detail": "Login successful",
            "first_login": first_login,
            "mfa_required": bool(mfa_key),
            "tokens": tokens,
            "prompt_enable_mfa": first_login or force_reprompt,
            "force_reprompt": force_reprompt,
            "unused_backup_codes_count": unused_count,
        }, status=200)

    def _check_force_mfa_reprompt(self, user):
        latest_reset = MFAResetRequest.objects.filter(user=user, approved=True).order_by('-approved_at').first()
        force_reprompt = False
        if latest_reset and not user.mfa_enabled:
            user.user_logged_in = False
            user.mfa_reset_required = True
            user.save(update_fields=['user_logged_in', 'mfa_reset_required'])
            force_reprompt = True
        return force_reprompt

    def _handle_mfa(self, user, mfa_key, tokens, first_login, unused_count):
        """Handle OTP verification and lockout."""
        if user.is_mfa_locked():
            lockout_seconds = int((user.lockout_until - timezone.now()).total_seconds())
            if lockout_seconds > 0:
                return Response({"detail": "Too many failed attempts. Account locked.",
                                 "lockout_seconds": lockout_seconds}, status=423)
            else:
                user.reset_mfa_attempts()

        otp = self.request.data.get('otp')
        totp_view = TOTPViewSet()
        totp_view.request = self.request
        totp_adapter = totp_view.adapter_class(self.request, user)

        if not otp:
            return Response({
                "detail": "MFA is enabled. Please provide OTP.",
                "mfa_required": True,
                "first_login": first_login,
                "tokens": tokens,
                "unused_backup_codes_count": unused_count
            }, status=206)

        if not totp_adapter.verify_login(otp):
            user.register_failed_mfa_attempt()
            logger.warning(f"Failed OTP attempt for user {user.username}")
            return Response({"detail": "Invalid OTP. Please try again.", "tokens": tokens}, status=400)

        # OTP verified
        user.reset_mfa_attempts()
        mfa_key.last_used = timezone.now()
        
        mfa_key.save(update_fields=['last_used'])

    def _complete_login(self, user, mfa_key, request):
        """Mark user as logged in and complete Django login."""
        self.user = user
        self.login()
        if not mfa_key or request.data.get("otp"):
            user.user_logged_in = True
            user.mfa_reset_required = False
            user.save(update_fields=['user_logged_in', 'mfa_reset_required'])


class MFAStatusView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        return Response({"mfa_enabled": request.user.mfa_enabled})


class MFADisableView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        user = request.user
        password = request.data.get("password")

        if not user.mfa_enabled:
            return Response({"detail": "MFA is already disabled."}, status=status.HTTP_400_BAD_REQUEST)
        if not password or authenticate(username=user.username, password=password) is None:
            return Response({"detail": "Incorrect password."}, status=status.HTTP_401_UNAUTHORIZED)

        User_Keys.objects.filter(username=user.username, key_type="TOTP", enabled=True).update(enabled=False)
        tokens = get_rotated_tokens_for_user(user)
        logger.info(f"MFA disabled for user {user.username}")
        return Response({"detail": "MFA disabled successfully.", "tokens": tokens}, status=200)


class MFAResetRequestView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        reason = request.data.get("reason", "")
        reset_request = MFAResetRequest.objects.create(user=request.user, reason=reason)
        logger.info(f"MFA reset requested by {request.user.username}")
        return Response({"detail": "MFA reset request submitted successfully.", "request_id": reset_request.id}, status=201)


class MFAResetApproveView(APIView):
    permission_classes = [IsAdminUser]

    def post(self, request, request_id):
        try:
            reset_request = MFAResetRequest.objects.get(id=request_id, approved=False)
        except MFAResetRequest.DoesNotExist:
            return Response({"detail": "Reset request not found or already approved."}, status=404)

        target_user = reset_request.user
        with transaction.atomic():
            User_Keys.objects.filter(username=target_user.username, key_type="TOTP", enabled=True).update(enabled=False)
            target_user.user_logged_in = False
            target_user.mfa_reset_required = True
            target_user.save(update_fields=['user_logged_in', 'mfa_reset_required'])

            reset_request.approved = True
            reset_request.force_mfa_reprompt = True
            reset_request.approved_at = timezone.now()
            reset_request.approved_by = request.user
            reset_request.save()

        tokens = get_rotated_tokens_for_user(target_user)
        logger.info(f"MFA reset approved by {request.user.username} for {target_user.username}")
        return Response({
            "detail": f"MFA reset approved for {target_user.username}. Please login again to re-setup MFA.",
            "tokens": tokens,
            "prompt_enable_mfa": True,
            "force_reprompt": True,
        }, status=200)


class MFABackupCodeGenerateView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        user = request.user
        existing_codes = user.backup_codes.filter(used=False)
        if existing_codes.exists():
            return Response({"detail": "You still have unused backup codes."}, status=400)

        codes = MFABackupCode.generate_codes(user, count=3)
        content = "Your MFA Backup Codes:\n\n" + "\n".join(codes)
        response = HttpResponse(content, content_type='text/plain')
        response['Content-Disposition'] = 'attachment; filename="backup_codes.txt"'
        response['Cache-Control'] = 'no-store'
        response['Pragma'] = 'no-cache'
        logger.info(f"MFA backup codes generated for {user.username}")
        return response


class MFABackupCodeVerifyView(APIView):

    def post(self, request):
        username = request.data.get("username")
        code = request.data.get("code")
        if not username or not code:
            return Response({"detail": "Username and backup code are required."}, status=400)

        try:
            
            user = User.objects.get(username=username)
        except User.DoesNotExist:
            return Response({"detail": "Invalid backup code."}, status=400)

        if not MFABackupCode.verify_code(user, code):
            return Response({"detail": "Invalid backup code."}, status=400)

       
        user.reset_mfa_attempts()
        User_Keys.objects.filter(username=user.username, key_type="TOTP", enabled=True).update(enabled=False)
        MFAResetRequest.objects.create(user=user, reason="Used backup code", approved=True, force_mfa_reprompt=True)
        tokens = get_rotated_tokens_for_user(user)
        logger.info(f"Backup code used for MFA reset by {user.username}")
        return Response({
            "detail": "Backup code accepted. Please login again to reset/re-setup MFA.",
            "tokens": tokens,
            "prompt_enable_mfa": True,
            "force_reprompt": True,
            "unused_backup_codes_count": user.backup_codes.filter(used=False).count(),
        }, status=200)
        


class WebAuthnRegisterOptions(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        user = request.user
        user_entity = PublicKeyCredentialUserEntity(
            id=str(user.id).encode("utf-8"),
            name=user.username,
            display_name=user.get_full_name() or user.username,
        )
        
        exclude = []
        for pk in user.passkeys.all():
            try:
                exclude.append({ "id": b64url_to_bytes(pk.credential_id), "type": "public-key"})
            except Exception:
                pass

      
        options, state = fido2_server.register_begin(
            user_entity,
            credentials=exclude, 
            user_verification="preferred",
        )

        public_key = options["publicKey"]

        # Encode challenge if bytes
        challenge = public_key["challenge"]
        if isinstance(challenge, bytes):
            public_key["challenge"] = websafe_encode(challenge)

        response_data = {
            "publicKey": {
                "challenge": public_key["challenge"],
                "rp": public_key["rp"],
                "user": public_key["user"],
                "pubKeyCredParams": public_key["pubKeyCredParams"],
                "timeout": public_key.get("timeout"),
                "attestation": public_key.get("attestation", "none"),
            }
        }

        request.session["webauthn_register_state"] = state

        return Response(response_data)


    
class WebAuthnRegisterVerify(APIView):
    def post(self, request):
        try:
            body = request.data
            client_data_b64 = body.get("clientDataJSON")
            att_obj_b64 = body.get("attestationObject")

            if not client_data_b64 or not att_obj_b64:
                return Response({"error": "Missing clientDataJSON or attestationObject"}, status=400)

            
            client_data = b64url_to_bytes(client_data_b64)
            att_obj = b64url_to_bytes(att_obj_b64)


            try:
                client_json = client_data.decode("utf-8")
                parsed_client = json.loads(client_json)
                print("clientData.type:", parsed_client.get("type"))
                print("clientData.origin:", parsed_client.get("origin"))
                print("clientData.challenge:", parsed_client.get("challenge"))
            except Exception as e:
                return Response({"error": f"Invalid clientDataJSON: {e}"}, status=400)

           
            try:
                cbor_decoded = cbor.decode(att_obj)
                if not isinstance(cbor_decoded, dict):
                    return Response({"error": "attestationObject did not decode to dict"}, status=400)
                print("attestationObject keys:", list(cbor_decoded.keys()))
            except Exception as e:
                return Response({"error": f"Invalid attestationObject: {e}"}, status=400)

           
            state = request.session.get("webauthn_register_state")
            if not state:
                return Response({"error": "No registration state in session"}, status=400)

           
            client_data_obj = CollectedClientData(client_data)
            att_obj_obj = AttestationObject(att_obj)

            auth_data = fido2_server.register_complete(state, client_data_obj, att_obj_obj)
            
           
            pk = auth_data.credential_data
            request.user.passkeys.create(
                credential_id=pk.credential_id,
                public_key=cbor.encode(pk.public_key),
                sign_count=auth_data.counter,
                device_name=body.get("device_name", "Unknown Device"),
            )

            
            request.session.pop("webauthn_register_state", None)

            return Response({"success": True})

        except Exception as e:
            return Response({"error": str(e)}, status=400)
        
