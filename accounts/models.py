"""Custom user model with a role used for role-based access control (RBAC)."""

from __future__ import annotations

from django.contrib.auth.models import AbstractUser
from django.db import models


class Role(models.TextChoices):
    ADMIN = "admin", "Administrator"
    INVESTIGATOR = "investigator", "Investigator"
    REVIEWER = "reviewer", "Read-only reviewer"


class User(AbstractUser):
    """A Snake Eyes account.

    The least-privileged role is the default, so a user created without an
    explicit role can only read. Superusers are always administrators.
    """

    role = models.CharField(max_length=20, choices=Role.choices, default=Role.REVIEWER, db_index=True)

    def save(self, *args, **kwargs):
        if self.is_superuser:
            self.role = Role.ADMIN
        super().save(*args, **kwargs)

    # Convenience permission checks used by views and templates -------------
    @property
    def is_admin_role(self) -> bool:
        return self.role == Role.ADMIN

    @property
    def can_write(self) -> bool:
        """Administrators and investigators may create and change records."""
        return self.role in (Role.ADMIN, Role.INVESTIGATOR)

    @property
    def can_view_audit(self) -> bool:
        return self.role in (Role.ADMIN, Role.INVESTIGATOR)

    @property
    def display_name(self) -> str:
        return self.get_full_name() or self.get_username()
