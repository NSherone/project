from django.urls import path
from django.http import HttpResponse

urlpatterns = [
    path('', lambda request: HttpResponse(f"Welcome to App1, {request.user.first_name}!")),
]
