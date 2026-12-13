"""Append-only audit trail.

Audit events can be created but never edited or deleted through the application:
``save()`` refuses to update an existing row, ``delete()`` is blocked, and the
queryset ``update``/``delete``/``bulk_update`` methods raise an error. This is an
application-level guarantee; Phase 6 adds database-level protection as well.
"""

from __future__ import annotations

from django.conf import settings
from django.db import models
from django.utils import timezone


class AuditImmutableError(Exception):
    """Raised when code tries to change or remove an audit event."""


class AuditAction(models.TextChoices):
    LOGIN = "auth.login", "Signed in"
    LOGOUT = "auth.logout", "Signed out"
    LOGIN_FAILED = "auth.login_failed", "Failed sign-in"
    LOGIN_LOCKED = "auth.login_locked", "Sign-in blocked (too many attempts)"
    PASSWORD_CHANGED = "auth.password_changed", "Password changed"
    USER_CREATED = "user.created", "User created"
    USER_UPDATED = "user.updated", "User updated"
    SCAN_RUN = "scan.run", "Scan run"
    SCAN_REJECTED = "scan.rejected", "Scan rejected"
    TARGET_CREATED = "target.created", "Authorized target added"
    TARGET_UPDATED = "target.updated", "Authorized target changed"
    REPORT_EXPORTED = "report.exported", "Report exported"
    EVIDENCE_UPLOADED = "evidence.uploaded", "Evidence uploaded"
    EVIDENCE_DOWNLOADED = "evidence.downloaded", "Evidence downloaded"
    EVIDENCE_VERIFIED = "evidence.verified", "Evidence integrity verified"
    EVIDENCE_INTEGRITY_FAILED = "evidence.integrity_failed", "Evidence integrity check FAILED"
    EVIDENCE_UPDATED = "evidence.updated", "Evidence details or notes changed"
    EVIDENCE_EXPORTED = "evidence.exported", "Evidence export generated"
    NETWORK_IMPORTED = "network.imported", "Network data imported"
    NETWORK_REJECTED = "network.rejected", "Network import rejected"
    NETWORK_EXPORTED = "network.exported", "Network analysis exported"
    CASE_CREATED = "case.created", "Case created"
    CASE_UPDATED = "case.updated", "Case updated"
    CASE_LINKED = "case.linked", "Item linked to or unlinked from a case"
    REPORT_GENERATED = "report.generated", "Report generated"
    REPORT_DOWNLOADED = "report.downloaded", "Generated report downloaded"


class AppendOnlyQuerySet(models.QuerySet):
    def update(self, **kwargs):
        raise AuditImmutableError("Audit events cannot be updated.")

    def bulk_update(self, objs, fields, batch_size=None):
        raise AuditImmutableError("Audit events cannot be updated.")

    def delete(self):
        raise AuditImmutableError("Audit events cannot be deleted.")


class AuditEvent(models.Model):
    timestamp = models.DateTimeField(default=timezone.now, db_index=True, editable=False)
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="audit_events",
    )
    # Kept separately so the record stays meaningful if the account is removed,
    # and so failed sign-ins (no valid user) can still name the attempted username.
    actor_label = models.CharField(max_length=150, blank=True)
    action = models.CharField(max_length=40, choices=AuditAction.choices, db_index=True)
    target = models.CharField(max_length=200, blank=True)
    detail = models.TextField(blank=True, max_length=1000)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=300, blank=True)

    objects = AppendOnlyQuerySet.as_manager()

    class Meta:
        ordering = ["-timestamp", "-id"]
        indexes = [models.Index(fields=["action", "-timestamp"])]

    def __str__(self) -> str:
        return f"{self.timestamp:%Y-%m-%d %H:%M:%S} {self.action} {self.actor_label}".strip()

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise AuditImmutableError("Audit events cannot be modified after they are written.")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise AuditImmutableError("Audit events cannot be deleted.")

    def get_action_display(self) -> str:
        """Label for the stored action, including the Phase 6 actions that are not in ``AuditAction``."""
        from . import activity
        return activity.label_for(self.action, dict(AuditAction.choices))

    @property
    def category(self) -> str:
        from . import activity
        return activity.category_of(self.action)

    @property
    def tone(self) -> str:
        """CSS badge suffix used by templates."""
        from . import activity
        if self.action in activity.DANGER:
            return "danger"
        if self.action in activity.LABELS:
            return "info"
        if self.action in (AuditAction.LOGIN_FAILED, AuditAction.LOGIN_LOCKED, AuditAction.SCAN_REJECTED,
                           AuditAction.EVIDENCE_INTEGRITY_FAILED, AuditAction.NETWORK_REJECTED):
            return "danger"
        if self.action in (AuditAction.USER_CREATED, AuditAction.USER_UPDATED, AuditAction.PASSWORD_CHANGED,
                           AuditAction.SCAN_RUN, AuditAction.TARGET_CREATED, AuditAction.TARGET_UPDATED,
                           AuditAction.REPORT_EXPORTED,
                           AuditAction.EVIDENCE_UPLOADED, AuditAction.EVIDENCE_DOWNLOADED, AuditAction.EVIDENCE_VERIFIED,
                           AuditAction.EVIDENCE_UPDATED, AuditAction.EVIDENCE_EXPORTED,
                           AuditAction.NETWORK_IMPORTED, AuditAction.NETWORK_EXPORTED,
                           AuditAction.CASE_CREATED, AuditAction.CASE_UPDATED, AuditAction.CASE_LINKED,
                           AuditAction.REPORT_GENERATED, AuditAction.REPORT_DOWNLOADED):
            return "info"
        return "muted"
