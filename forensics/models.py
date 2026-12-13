from __future__ import annotations

import re

from django.conf import settings
from django.db import models
from django.utils import timezone

from audit.models import AppendOnlyQuerySet, AuditImmutableError


class EvidenceImmutableError(Exception):
    """Raised when code tries to alter fixed evidence facts or delete an item."""


class IntegrityStatus(models.TextChoices):
    UNVERIFIED = "unverified", "Not yet verified"
    VERIFIED = "verified", "Verified"
    FAILED = "failed", "FAILED: hash mismatch"
    MISSING = "missing", "FAILED: file missing"


class CustodyAction(models.TextChoices):
    CASE_UNLINKED = "case_unlinked", "Unlinked from an investigation case"
    UPLOADED = "uploaded", "Uploaded and stored"
    ANALYZED = "analyzed", "Analysed on a working copy"
    STORAGE_VERIFIED = "storage_verified", "Hash re-verified after storage"
    DOWNLOADED = "downloaded", "Original downloaded"
    INTEGRITY_OK = "integrity_ok", "Integrity check passed"
    INTEGRITY_FAILED = "integrity_failed", "Integrity check FAILED"
    FILE_MISSING = "file_missing", "Stored file missing"
    NOTE_ADDED = "note_added", "Note added"
    DETAILS_UPDATED = "details_updated", "Details updated"
    CASE_LINKED = "case_linked", "Linked to an investigation case"
    EXPORTED = "exported", "Item report generated"
    NETWORK_ANALYZED = "network_analyzed", "Used as a network analysis source"


class NoDeleteQuerySet(models.QuerySet):
    def delete(self):
        raise EvidenceImmutableError("Evidence items cannot be deleted.")


class EvidenceItem(models.Model):
    """One preserved evidence file. The facts about the file never change after upload."""

    # Only these fields may be saved after creation (see save()).
    MUTABLE_FIELDS = frozenset(
        {"description", "case_reference", "integrity_status", "last_verified_at", "last_verified_by_label"}
    )

    stored_name = models.CharField(max_length=32, unique=True, editable=False)
    original_filename = models.CharField(max_length=255)
    extension = models.CharField(max_length=20, blank=True)
    size = models.BigIntegerField()
    sha256 = models.CharField(max_length=64, db_index=True)
    md5 = models.CharField(max_length=32, blank=True, help_text="Legacy identification only. MD5 is not collision-resistant.")

    claimed_mime = models.CharField(max_length=100, blank=True)
    detected_mime = models.CharField(max_length=100)
    detected_label = models.CharField(max_length=120)
    detected_kind = models.CharField(max_length=20)
    extension_mismatch = models.BooleanField(default=False, db_index=True)
    mismatch_severity = models.CharField(max_length=10, default="none")
    mismatch_detail = models.CharField(max_length=300, blank=True)
    risk_level = models.CharField(max_length=10, default="none", db_index=True)
    flags = models.JSONField(default=list, blank=True)
    extra_metadata = models.JSONField(default=dict, blank=True)
    entropy = models.FloatField(null=True, blank=True)
    stored_mtime = models.DateTimeField(null=True, blank=True)

    description = models.CharField(max_length=300, blank=True)
    source_note = models.TextField(blank=True, help_text="Where and how the item was acquired.")
    case_reference = models.CharField(max_length=100, blank=True, db_index=True)

    uploaded_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    uploaded_by_label = models.CharField(max_length=150, blank=True)
    uploaded_at = models.DateTimeField(default=timezone.now, db_index=True, editable=False)

    integrity_status = models.CharField(max_length=12, choices=IntegrityStatus.choices, default=IntegrityStatus.UNVERIFIED, db_index=True)
    last_verified_at = models.DateTimeField(null=True, blank=True)
    last_verified_by_label = models.CharField(max_length=150, blank=True)

    objects = NoDeleteQuerySet.as_manager()

    class Meta:
        ordering = ["-uploaded_at", "-id"]

    def __str__(self) -> str:
        return f"{self.evidence_id} {self.original_filename}"

    def save(self, *args, **kwargs):
        if not self._state.adding:
            fields = kwargs.get("update_fields")
            if fields is None or set(fields) - self.MUTABLE_FIELDS:
                raise EvidenceImmutableError("Only description, case reference and integrity status may change after upload.")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise EvidenceImmutableError("Evidence items cannot be deleted.")

    @property
    def evidence_id(self) -> str:
        return f"EV-{self.uploaded_at.year}-{self.pk:06d}" if self.pk else "EV-pending"

    @staticmethod
    def pk_from_evidence_id(text: str) -> int | None:
        match = re.fullmatch(r"EV-\d{4}-(\d{1,9})", text.strip().upper())
        return int(match.group(1)) if match else None

    @property
    def download_name(self) -> str:
        return self.original_filename or "evidence.bin"

    @property
    def risk_tone(self) -> str:
        return {"high": "danger", "medium": "warn", "low": "info"}.get(self.risk_level, "ok")

    @property
    def integrity_tone(self) -> str:
        return {"verified": "ok", "failed": "danger", "missing": "danger"}.get(self.integrity_status, "muted")


class CustodyEvent(models.Model):
    """Append-only, hash-chained chain-of-custody entry for one evidence item."""

    evidence = models.ForeignKey(EvidenceItem, on_delete=models.PROTECT, related_name="custody_events")
    timestamp = models.DateTimeField(default=timezone.now, editable=False)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    actor_label = models.CharField(max_length=150, blank=True)
    action = models.CharField(max_length=24, choices=CustodyAction.choices)
    detail = models.TextField(blank=True, max_length=1000)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    prev_hash = models.CharField(max_length=64)
    entry_hash = models.CharField(max_length=64)

    objects = AppendOnlyQuerySet.as_manager()

    class Meta:
        ordering = ["id"]
        indexes = [models.Index(fields=["evidence", "id"])]

    def __str__(self) -> str:
        return f"{self.evidence.evidence_id} {self.action}"

    @staticmethod
    def hash_fields(evidence_id, timestamp, actor_label, action, detail, ip) -> dict:
        return {
            "evidence": evidence_id,
            "timestamp": timestamp.isoformat(),
            "actor": actor_label,
            "action": action,
            "detail": detail,
            "ip": ip or "",
        }

    def fields_for_hash(self) -> dict:
        return self.hash_fields(self.evidence.evidence_id, self.timestamp, self.actor_label, self.action, self.detail, self.ip_address)

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise AuditImmutableError("Custody events cannot be modified.")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise AuditImmutableError("Custody events cannot be deleted.")


class EvidenceNote(models.Model):
    """Append-only investigator note attached to an evidence item."""

    evidence = models.ForeignKey(EvidenceItem, on_delete=models.PROTECT, related_name="notes")
    author = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    author_label = models.CharField(max_length=150, blank=True)
    body = models.TextField(max_length=2000)
    created_at = models.DateTimeField(default=timezone.now, editable=False)

    objects = AppendOnlyQuerySet.as_manager()

    class Meta:
        ordering = ["created_at", "id"]

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise AuditImmutableError("Notes cannot be modified.")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise AuditImmutableError("Notes cannot be deleted.")
