"""Threat records for defensive tracking. This module stores what was *reported*; it never contacts any
system and holds no exploit code. Updates and notes are append-only so the history cannot be rewritten."""

from __future__ import annotations

from django.conf import settings
from django.db import models
from django.utils import timezone

from audit.models import AppendOnlyQuerySet, AuditImmutableError
from cases.models import InvestigationCase
from scanner.models import Severity


class Threat(models.Model):
    class Category(models.TextChoices):
        MALWARE = "malware", "Malware"
        RANSOMWARE = "ransomware", "Ransomware"
        PHISHING = "phishing", "Phishing / social engineering"
        INTRUSION = "intrusion", "Intrusion / unauthorized access"
        VULNERABILITY = "vulnerability", "Vulnerability / exposure"
        DATA_EXPOSURE = "data_exposure", "Data exposure"
        DOS = "dos", "Denial of service"
        INSIDER = "insider", "Insider risk"
        SUPPLY_CHAIN = "supply_chain", "Supply chain"
        OTHER = "other", "Other"

    class Status(models.TextChoices):
        NEW = "new", "New"
        INVESTIGATING = "investigating", "Investigating"
        CONFIRMED = "confirmed", "Confirmed"
        MITIGATED = "mitigated", "Mitigated"
        CLOSED = "closed", "Closed"
        FALSE_POSITIVE = "false_positive", "False positive"

    title = models.CharField(max_length=200)
    description = models.TextField(blank=True, max_length=5000)
    category = models.CharField(max_length=16, choices=Category.choices, default=Category.OTHER, db_index=True)
    severity = models.PositiveSmallIntegerField(choices=Severity.choices, default=Severity.MEDIUM, db_index=True)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.NEW, db_index=True)
    source = models.CharField(max_length=200, blank=True, help_text="Who or what reported it, for example 'SOC ticket 4411' or 'vendor advisory'.")
    first_seen = models.DateField(null=True, blank=True)
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="owned_threats")
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    created_by_label = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now, editable=False, db_index=True)
    updated_at = models.DateTimeField(auto_now=True, db_index=True)
    cases = models.ManyToManyField(InvestigationCase, blank=True, related_name="threats")

    class Meta:
        ordering = ["-updated_at", "-id"]

    def __str__(self) -> str:
        return f"{self.threat_id} {self.title}"

    @property
    def threat_id(self) -> str:
        return f"TI-{self.created_at.year}-{self.pk:04d}" if self.pk else "TI-pending"

    @staticmethod
    def pk_from_threat_id(text: str) -> int | None:
        import re
        match = re.fullmatch(r"TI-\d{4}-(\d{1,9})", text.strip().upper())
        return int(match.group(1)) if match else None

    @property
    def is_closed(self) -> bool:
        return self.status in (self.Status.CLOSED, self.Status.FALSE_POSITIVE)

    @property
    def severity_slug(self) -> str:
        return Severity(self.severity).name.lower()

    @property
    def status_tone(self) -> str:
        return {"new": "info", "investigating": "warn", "confirmed": "danger", "mitigated": "ok", "closed": "muted", "false_positive": "muted"}[self.status]


class ThreatAsset(models.Model):
    """A system or asset the threat affects (a name or identifier only, never credentials)."""

    class AssetType(models.TextChoices):
        HOST = "host", "Server / host"
        ENDPOINT = "endpoint", "Workstation / endpoint"
        APPLICATION = "application", "Application / service"
        NETWORK = "network", "Network / device"
        ACCOUNT = "account", "Account / identity"
        DATA = "data", "Data / records"
        OTHER = "other", "Other"

    threat = models.ForeignKey(Threat, on_delete=models.CASCADE, related_name="assets")
    name = models.CharField(max_length=200)
    asset_type = models.CharField(max_length=12, choices=AssetType.choices, default=AssetType.HOST)
    impact = models.CharField(max_length=300, blank=True, help_text="How this asset is affected.")
    added_by_label = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now, editable=False)

    class Meta:
        ordering = ["created_at", "id"]
        constraints = [models.UniqueConstraint(fields=["threat", "name", "asset_type"], name="uniq_threat_asset")]


class ThreatNote(models.Model):
    threat = models.ForeignKey(Threat, on_delete=models.CASCADE, related_name="notes")
    author = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    author_label = models.CharField(max_length=150, blank=True)
    body = models.TextField(max_length=3000)
    created_at = models.DateTimeField(default=timezone.now, editable=False)

    objects = AppendOnlyQuerySet.as_manager()

    class Meta:
        ordering = ["created_at", "id"]

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise AuditImmutableError("Threat notes cannot be modified.")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise AuditImmutableError("Threat notes cannot be deleted.")


class ThreatUpdate(models.Model):
    """Append-only history: one row for every change to a threat."""

    class Kind(models.TextChoices):
        CREATED = "created", "Threat recorded"
        DETAILS = "details_updated", "Details updated"
        STATUS = "status_changed", "Status changed"
        SEVERITY = "severity_changed", "Severity changed"
        OWNER = "owner_changed", "Owner changed"
        ASSET_ADDED = "asset_added", "Affected asset added"
        ASSET_REMOVED = "asset_removed", "Affected asset removed"
        NOTE = "note_added", "Note added"
        CASE_LINKED = "case_linked", "Linked to case"
        CASE_UNLINKED = "case_unlinked", "Unlinked from case"

    threat = models.ForeignKey(Threat, on_delete=models.CASCADE, related_name="updates")
    timestamp = models.DateTimeField(default=timezone.now, editable=False, db_index=True)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    actor_label = models.CharField(max_length=150, blank=True)
    kind = models.CharField(max_length=20, choices=Kind.choices)
    detail = models.TextField(blank=True, max_length=1000)

    objects = AppendOnlyQuerySet.as_manager()

    class Meta:
        ordering = ["timestamp", "id"]
        indexes = [models.Index(fields=["threat", "id"])]

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise AuditImmutableError("Threat history cannot be modified.")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise AuditImmutableError("Threat history cannot be deleted.")
