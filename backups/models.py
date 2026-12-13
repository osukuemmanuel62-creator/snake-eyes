from __future__ import annotations

from django.conf import settings
from django.db import models
from django.utils import timezone


class BackupRecord(models.Model):
    """One database backup file (created here, or uploaded and validated)."""

    class Kind(models.TextChoices):
        CREATED = "created", "Created here"
        UPLOADED = "uploaded", "Uploaded"

    class Status(models.TextChoices):
        VALID = "valid", "Valid"
        INVALID = "invalid", "Invalid"
        MISSING = "missing", "File missing"
        DELETED = "deleted", "Deleted"

    filename = models.CharField(max_length=120, unique=True, editable=False)
    kind = models.CharField(max_length=10, choices=Kind.choices, default=Kind.CREATED)
    note = models.CharField(max_length=200, blank=True)
    size = models.BigIntegerField(default=0)
    sha256 = models.CharField(max_length=64)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.VALID, db_index=True)
    validation = models.JSONField(default=dict, blank=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    created_by_label = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now, editable=False, db_index=True)
    last_checked_at = models.DateTimeField(null=True, blank=True)
    deleted_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at", "-id"]

    def __str__(self) -> str:
        return f"BK-{self.pk} {self.filename}"

    @property
    def backup_id(self) -> str:
        return f"BK-{self.pk:04d}" if self.pk else "BK-pending"

    @property
    def tone(self) -> str:
        return {"valid": "ok", "invalid": "danger", "missing": "danger", "deleted": "muted"}[self.status]

    @property
    def file_available(self) -> bool:
        return self.status in (self.Status.VALID, self.Status.INVALID)


class RestoreRecord(models.Model):
    """History of restore copies prepared from a backup. The live database is never replaced by Snake Eyes."""

    backup = models.ForeignKey(BackupRecord, on_delete=models.PROTECT, related_name="restores")
    staged_filename = models.CharField(max_length=120)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    created_by_label = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now, editable=False)
    validation = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-created_at", "-id"]
