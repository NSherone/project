from django.urls import path
from .views import SSOLoginAPIView, SSOCallbackAPIView
from . import views

urlpatterns = [
    path('<str:app_name>/login/', SSOLoginAPIView.as_view(), name='api-sso-login'),
    path('sso/oidc/callback/', SSOCallbackAPIView.as_view(), name='api-sso-callback'),
    path('<str:app_name>/logout/', views.sso_logout, name='sso-logout'),
]
