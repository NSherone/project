from rest_framework.views import APIView
from django.shortcuts import redirect
from django.contrib.auth import get_user_model, login, logout
from .oauth import oauth
from .utils import get_rotate_tokens_for_user
from django.contrib.auth.decorators import login_required
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build

User = get_user_model()


class SSOLoginAPIView(APIView):
    def get(self, request, app_name):
        redirect_uri = request.build_absolute_uri("/sso/oidc/callback/")
    
        return oauth.google.authorize_redirect(
            request,
            redirect_uri,
            state=app_name
        )

class SSOCallbackAPIView(APIView):
  
    def get(self, request):
        try:
            token = oauth.google.authorize_access_token(request)
        except Exception as e:
            return redirect("/") 
        user_info = token.get("userinfo") or oauth.google.parse_id_token(request, token)
        email = user_info["email"]

        user, created = User.objects.get_or_create(username=email, defaults={"email": email})
        user.first_name = user_info.get("given_name", "")
        user.save()
        
        user.google_access_token = token['access_token']
        if token.get('refresh_token'): 
            user.google_refresh_token = token['refresh_token']
        user.save()
        
        login(request, user)
        get_rotate_tokens_for_user(user)

        app_name = request.GET.get("state", "app1")
        if app_name not in ["app1", "app2"]:
            app_name = "app1"

        return redirect(f"/{app_name}/")



@login_required
def sso_logout(request, app_name):
    logout(request)
    response = redirect("/")  
    response.delete_cookie("sessionid")
    response.delete_cookie("csrftoken")
    end_session_endpoint = oauth.google.load_server_metadata().get("end_session_endpoint")

    if end_session_endpoint:
        return redirect(f"{end_session_endpoint}?post_logout_redirect_uri=http://127.0.0.1:8000//")

    return response


