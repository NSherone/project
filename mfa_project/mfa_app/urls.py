from django.urls import path, include
from rest_framework.routers import DefaultRouter
from dj_rest_auth_mfa.totp.views import TOTPViewSet
from .views import (
    login_page,
    MFAProtectedLoginView,
    MFAStatusView,
    MFADisableView,
    MFAResetRequestView,
    MFAResetApproveView,
    MFABackupCodeGenerateView,
    MFABackupCodeVerifyView,
    WebAuthnRegisterOptions,
    WebAuthnRegisterVerify,
    #WebAuthnLoginOptions,   # NEW
    #WebAuthnLoginVerify,    # NEW
)
from rest_framework_simplejwt.views import TokenObtainPairView, TokenRefreshView

# Router for TOTP endpoints
router = DefaultRouter()
router.register(r'totp', TOTPViewSet, basename='totp')

urlpatterns = [
    # -----------------------------
    # Frontend page
    # -----------------------------
    path("login/", login_page, name="login"),

    # -----------------------------
    # MFA-enabled login
    # -----------------------------
    path("api/login/", MFAProtectedLoginView.as_view(), name="login-mfa"),

    # -----------------------------
    # MFA management
    # -----------------------------
    path("api/mfa/status/", MFAStatusView.as_view(), name="mfa-status"),
    path("api/mfa/disable/", MFADisableView.as_view(), name="mfa-disable"),
    path("api/mfa/reset-request/", MFAResetRequestView.as_view(), name="mfa-reset-request"),
    path("api/mfa/reset-approve/<int:request_id>/", MFAResetApproveView.as_view(), name="mfa-reset-approve"),

    # -----------------------------
    # Backup codes
    # -----------------------------
    path("api/mfa/backup-codes/generate/", MFABackupCodeGenerateView.as_view(), name="mfa-backup-generate"),
    path("api/mfa/backup/verify/", MFABackupCodeVerifyView.as_view(), name="mfa-backup-verify"),

    # -----------------------------
    # JWT token endpoints
    # -----------------------------
    path("api/token/", TokenObtainPairView.as_view(), name="token_obtain_pair"),
    path("api/token/refresh/", TokenRefreshView.as_view(), name="token_refresh"),

    # -----------------------------
    # Include TOTP router URLs
    # -----------------------------
    path("api/", include(router.urls)),

    # -----------------------------
    # WebAuthn / Passkey registration
    # -----------------------------
    path("webauthn/register/options/", WebAuthnRegisterOptions.as_view(), name="webauthn-register-options"),
    path("webauthn/register/verify/", WebAuthnRegisterVerify.as_view(), name="webauthn-register-verify"),

    # -----------------------------
    # WebAuthn / Passkey login
    # -----------------------------
    #path("webauthn/login/options/", WebAuthnLoginOptions.as_view(), name="webauthn-login-options"),
    #path("webauthn/login/verify/", WebAuthnLoginVerify.as_view(), name="webauthn-login-verify"),
]
