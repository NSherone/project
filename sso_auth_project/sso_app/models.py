from django.contrib.auth.models import AbstractUser
from django.db import models

class AppAccess(models.Model):
    name = models.CharField(max_length=50, unique=True)

class CustomUser(AbstractUser):
    allowed_apps = models.ManyToManyField(AppAccess, blank=True)