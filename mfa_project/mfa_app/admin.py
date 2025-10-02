from django.contrib import admin
from django.contrib.auth.admin import UserAdmin
from django.utils import timezone
from .models import CustomUser, MFAResetRequest, MFABackupCode,DeletedUsername,UserPassKey
from mfa.models import User_Keys
from django.core.exceptions import ValidationError
from django.contrib import messages

class CustomUserAdmin(UserAdmin):
    list_display = UserAdmin.list_display + (
        'mfa_enabled', 'otp_attempts', 'lockout_until', 'last_login','user_logged_in','mfa_reset_required',
    )
    readonly_fields = ('otp_attempts', 'lockout_until')  
    
    
    def save_model(self, request, obj, form, change):
        if not change:  
            if CustomUser.objects.filter(username=obj.username).exists() or DeletedUsername.objects.filter(username=obj.username).exists():
                self.message_user(
                    request, 
                    "This username has already been used. Please choose another.", 
                    level=messages.ERROR
                )
                return  
        super().save_model(request, obj, form, change)

    def response_add(self, request, obj, post_url_continue=None):
       
        if obj.pk is None:
            from django.urls import reverse
            from django.shortcuts import redirect
            return redirect(reverse('admin:%s_%s_add' % (obj._meta.app_label, obj._meta.model_name)))
        return super().response_add(request, obj, post_url_continue)
        
    def delete_model(self, request, obj):
        obj.soft_delete()

    def delete_queryset(self, request, queryset):
        for obj in queryset:
            obj.soft_delete()



admin.site.register(CustomUser, CustomUserAdmin)


class MFAResetRequestAdmin(admin.ModelAdmin):
    list_display = ('user', 'approved', 'created_at', 'approved_at', 'approved_by')
    list_filter = ('approved', 'created_at', 'approved_at')
    search_fields = ('user__username', 'reason')
    readonly_fields = ('created_at', 'approved_at', 'approved_by')
    actions = ['approve_requests']

    def approve_requests(self, request, queryset):
        for reset_request in queryset.filter(approved=False):
            User_Keys.objects.filter(
                username=reset_request.user.username,
                key_type="TOTP",
                enabled=True
            ).update(enabled=False)

            reset_request.approved = True
            reset_request.approved_at = timezone.now()
            reset_request.approved_by = request.user
            reset_request.save()
        self.message_user(request, "Selected requests approved and MFA disabled.")

    approve_requests.short_description = "Approve selected MFA reset requests"


admin.site.register(MFAResetRequest, MFAResetRequestAdmin)


class MFABackupCodeAdmin(admin.ModelAdmin):
    list_display = ('user', 'used', 'created_at')
    list_filter = ('used', 'created_at')
    search_fields = ('user__username',)
    readonly_fields = ('code_hash', 'created_at', 'used')

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


admin.site.register(MFABackupCode, MFABackupCodeAdmin)

class UserPassKeyAdmin(admin.ModelAdmin):
    list_display = [field.name for field in UserPassKey._meta.fields]  

admin.site.register(UserPassKey, UserPassKeyAdmin)


from .models import DeletedUsername

class DeletedUsernameAdmin(admin.ModelAdmin):
    list_display = ('username', 'deleted_at')
    search_fields = ('username',)
    readonly_fields = ('username', 'deleted_at')

    def has_add_permission(self, request):
        return False 
    def has_change_permission(self, request, obj=None):
        return False  

admin.site.register(DeletedUsername, DeletedUsernameAdmin)


