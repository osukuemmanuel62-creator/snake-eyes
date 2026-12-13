"""Public-registration state. These are NEW tables; the existing user model is not changed.

A user with no RegistrationProfile (every account that existed before Phase 7, and every account an administrator
creates) is unaffected by this app.
"""

from __future__ import annotations

from django.conf import settings
from django.db import models
from django.utils import timezone


class Status(models.TextChoices):
    PENDING = "pending", "Awaiting email verification"
    VERIFIED = "verified", "Email verified"
    ADMIN_ACTIVATED = "admin_activated", "Activated by administrator"
    BLOCKED = "blocked", "Blocked by administrator"


class RegistrationProfile(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="registration")
    # Lower-cased email at registration time. Unique so that two simultaneous sign-ups cannot share an address.
    email_key = models.CharField(max_length=254, unique=True)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.PENDING, db_index=True)
    registered_at = models.DateTimeField(default=timezone.now)
    verified_at = models.DateTimeField(null=True, blank=True)
    # Sending limits (kept in the database so they hold across several server processes).
    last_code_sent_at = models.DateTimeField(null=True, blank=True)
    send_window_started_at = models.DateTimeField(null=True, blank=True)
    send_count = models.PositiveSmallIntegerField(default=0)
    # Guessing limits across all codes of this account.
    failed_attempts = models.PositiveSmallIntegerField(default=0)
    locked_until = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-registered_at"]

    def __str__(self) -> str:
        return f"{self.user_id}:{self.status}"

    @property
    def is_pending(self) -> bool:
        return self.status == Status.PENDING


class EmailOTP(models.Model):
    """One verification code. Only a keyed hash is stored, never the code itself."""

    profile = models.ForeignKey(RegistrationProfile, on_delete=models.CASCADE, related_name="codes")
    salt = models.CharField(max_length=32)
    code_hash = models.CharField(max_length=64)
    created_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField()
    attempts = models.PositiveSmallIntegerField(default=0)
    consumed_at = models.DateTimeField(null=True, blank=True)
    invalidated_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def is_usable(self, now=None) -> bool:
        now = now or timezone.now()
        return self.consumed_at is None and self.invalidated_at is None and self.expires_at > now
