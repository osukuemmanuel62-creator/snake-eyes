"""Record authentication events from Django's built-in signals."""

from __future__ import annotations

from django.contrib.auth.signals import user_logged_in, user_logged_out, user_login_failed
from django.dispatch import receiver

from .models import AuditAction
from .services import record


@receiver(user_logged_in)
def _on_login(sender, request, user, **kwargs):
    record(AuditAction.LOGIN, request=request, actor=user)


@receiver(user_logged_out)
def _on_logout(sender, request, user, **kwargs):
    if user is not None:
        record(AuditAction.LOGOUT, request=request, actor=user)


@receiver(user_login_failed)
def _on_login_failed(sender, credentials, request=None, **kwargs):
    # Only the attempted username is stored - never the password.
    record(AuditAction.LOGIN_FAILED, request=request, actor_label=str(credentials.get("username", "")))
