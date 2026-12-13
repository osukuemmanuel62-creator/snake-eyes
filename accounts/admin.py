from django.contrib import admin
from django.contrib.auth.admin import UserAdmin

from .models import User


@admin.register(User)
class SnakeUserAdmin(UserAdmin):
    fieldsets = UserAdmin.fieldsets + (("Snake Eyes", {"fields": ("role",)}),)
    add_fieldsets = UserAdmin.add_fieldsets + (("Snake Eyes", {"fields": ("role",)}),)
    list_display = ("username", "email", "role", "is_active", "last_login")
    list_filter = ("role", "is_active")
