from django.contrib.auth.models import AbstractUser
from mfa.models import User_Keys
from django.conf import settings
from django.utils import timezone
from django.db import models
from datetime import timedelta
import secrets, hashlib
from django.db import transaction



class CustomUser(AbstractUser):
    otp_attempts = models.IntegerField(default=0)
    lockout_until = models.DateTimeField(null=True, blank=True)
    mfa_reset_required = models.BooleanField(default=False)
    user_logged_in = models.BooleanField(default=False)  

    @property
    def mfa_enabled(self):
        return User_Keys.objects.filter(username=self.username, key_type="TOTP", enabled=True).exists()
    
    @property
    def passkeys_enabled(self):
        return self.passkeys.exists()

    def is_mfa_locked(self):
        if self.lockout_until and timezone.now() < self.lockout_until:
            return True
        return False

    def register_failed_mfa_attempt(self, max_attempts=3, lockout_minutes=1):
        self.otp_attempts += 1
        if self.otp_attempts >= max_attempts:
            self.lockout_until = timezone.now() + timedelta(minutes=lockout_minutes)
            self.otp_attempts = 0  
        self.save()

    def reset_mfa_attempts(self):
        self.otp_attempts = 0
        self.lockout_until = None
        self.save()
        
    def soft_delete(self):
        from .models import DeletedUsername

        with transaction.atomic():
            DeletedUsername.objects.create(username=self.username)
            self.delete() 
            
    
    def save(self, *args, **kwargs):
        if not self.pk: 
            if self.is_staff or self.is_superuser:
                self.user_logged_in = True
        super().save(*args, **kwargs)
        
        
class DeletedUsername(models.Model):
    username = models.CharField(max_length=150, unique=True)
    deleted_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.username
    


class MFAResetRequest(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    reason = models.TextField(blank=True, null=True)
    approved = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    approved_at = models.DateTimeField(blank=True, null=True)
    force_mfa_reprompt = models.BooleanField(default=False)
    approved_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, 
        related_name="approved_mfa_resets", 
        on_delete=models.SET_NULL, 
        null=True, blank=True
    )

    def __str__(self):
        return f"{self.user.username} - {'Approved' if self.approved else 'Pending'}"
    
class MFABackupCode(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="backup_codes")
    code_hash = models.CharField(max_length=128)  
    used = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    
    @staticmethod
    def hash_code(raw_code: str) -> str:
        return hashlib.sha256(raw_code.encode()).hexdigest()


    @staticmethod
    def generate_codes(user, count=10):
        codes = []
        objs = []
        for _ in range(count):
            raw_code = secrets.token_hex(4) 
            code_hash = hashlib.sha256(raw_code.encode()).hexdigest()
            objs.append(MFABackupCode(user=user, code_hash=code_hash))
            codes.append(raw_code)
        MFABackupCode.objects.bulk_create(objs)
        return codes

    @staticmethod
    def verify_code(user, raw_code):
        code_hash = hashlib.sha256(raw_code.encode()).hexdigest()
        try:
            code = MFABackupCode.objects.get(user=user, code_hash=code_hash, used=False)
            code.used = True
            code.save()
            return True
        except MFABackupCode.DoesNotExist:
            return False
        
class UserPassKey(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL,on_delete=models.CASCADE,related_name='passkeys')
    credential_id =  models.CharField(max_length=255,unique=True)
    public_key = models.BinaryField()
    sign_count = models.IntegerField(default=0)
    aaguid = models.CharField(max_length=36,blank=True,null=True)
    attestation_fmt = models.CharField(max_length=50,blank=True,null=True)
    backed_up = models.BooleanField(default=False)
    device_name =models.CharField(max_length=100,blank=True,null=True)
    last_used = models.DateTimeField(blank=True,null=True)
    created_at = models.DateTimeField(auto_now_add=True)
    
    def __str__(self):
        return f"{self.user.username} - {self.device_name or 'Unamed Device'}"
    
    