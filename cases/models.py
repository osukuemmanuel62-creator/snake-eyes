from __future__ import annotations

import re

from django.conf import settings
from django.db import models
from django.utils import timezone

from audit.models import AppendOnlyQuerySet, AuditImmutableError
from forensics.models import EvidenceItem
from network_analysis.models import NetworkImport
from scanner.models import Scan, Severity


class InvestigationCase(models.Model):
    class Status(models.TextChoices):
        OPEN = "open", "Open"
        IN_PROGRESS = "in_progress", "In progress"
        IN_REVIEW = "in_review", "In review"
        CLOSED = "closed", "Closed"

    class Priority(models.IntegerChoices):
        LOW = 1, "Low"
        MEDIUM = 2, "Medium"
        HIGH = 3, "High"
        CRITICAL = 4, "Critical"

    title = models.CharField(max_length=200)
    description = models.TextField(blank=True, max_length=5000)
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.OPEN, db_index=True)
    priority = models.PositiveSmallIntegerField(choices=Priority.choices, default=Priority.MEDIUM, db_index=True)
    assigned_to = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="assigned_cases")
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    created_by_label = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now, db_index=True, editable=False)
    updated_at = models.DateTimeField(auto_now=True, db_index=True)
    closed_at = models.DateTimeField(null=True, blank=True)
    resolution = models.TextField(blank=True, max_length=2000)

    scans = models.ManyToManyField(Scan, blank=True, related_name="cases")
    evidence_items = models.ManyToManyField(EvidenceItem, blank=True, related_name="cases")
    network_imports = models.ManyToManyField(NetworkImport, blank=True, related_name="cases")

    class Meta:
        ordering = ["-updated_at", "-id"]

    def __str__(self) -> str:
        return f"{self.case_id} {self.title}"

    @property
    def case_id(self) -> str:
        return f"CASE-{self.created_at.year}-{self.pk:04d}" if self.pk else "CASE-pending"

    @staticmethod
    def pk_from_case_id(text: str) -> int | None:
        match = re.fullmatch(r"CASE-\d{4}-(\d{1,9})", text.strip().upper())
        return int(match.group(1)) if match else None

    @property
    def is_closed(self) -> bool:
        return self.status == self.Status.CLOSED

    @property
    def status_tone(self) -> str:
        return {"open": "info", "in_progress": "warn", "in_review": "warn", "closed": "muted"}[self.status]

    @property
    def priority_slug(self) -> str:
        return {1: "low", 2: "medium", 3: "high", 4: "critical"}[self.priority]


class CaseNote(models.Model):
    """Append-only note."""

    case = models.ForeignKey(InvestigationCase, on_delete=models.CASCADE, related_name="notes")
    author = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    author_label = models.CharField(max_length=150, blank=True)
    body = models.TextField(max_length=2000)
    created_at = models.DateTimeField(default=timezone.now, editable=False)

    objects = AppendOnlyQuerySet.as_manager()

    class Meta:
        ordering = ["created_at", "id"]

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise AuditImmutableError("Case notes cannot be modified.")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise AuditImmutableError("Case notes cannot be deleted.")


class CaseFinding(models.Model):
    """An analyst's conclusion recorded on the case (separate from automatic scan findings)."""

    class Status(models.TextChoices):
        OPEN = "open", "Open"
        CONFIRMED = "confirmed", "Confirmed"
        RESOLVED = "resolved", "Resolved"
        FALSE_POSITIVE = "false_positive", "False positive"

    case = models.ForeignKey(InvestigationCase, on_delete=models.CASCADE, related_name="case_findings")
    title = models.CharField(max_length=200)
    severity = models.PositiveSmallIntegerField(choices=Severity.choices, default=Severity.MEDIUM)
    description = models.TextField(blank=True, max_length=3000)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.OPEN)
    created_by_label = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now, editable=False)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-severity", "created_at", "id"]

    @property
    def severity_slug(self) -> str:
        return Severity(self.severity).name.lower()


class CaseRemediation(models.Model):
    class Status(models.TextChoices):
        TODO = "todo", "To do"
        IN_PROGRESS = "in_progress", "In progress"
        DONE = "done", "Done"
        WONT_DO = "wont_do", "Won't do"

    case = models.ForeignKey(InvestigationCase, on_delete=models.CASCADE, related_name="remediations")
    finding = models.ForeignKey(CaseFinding, null=True, blank=True, on_delete=models.SET_NULL, related_name="remediations")
    title = models.CharField(max_length=200)
    details = models.TextField(blank=True, max_length=3000)
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.TODO)
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    due_date = models.DateField(null=True, blank=True)
    created_by_label = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now, editable=False)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["status", "due_date", "id"]

    @property
    def is_overdue(self) -> bool:
        return bool(self.due_date and self.status in ("todo", "in_progress") and self.due_date < timezone.now().date())


class CaseEvent(models.Model):
    """Append-only timeline entry. Every change to a case writes one."""

    class Kind(models.TextChoices):
        CREATED = "created", "Case created"
        DETAILS = "details_updated", "Details updated"
        STATUS = "status_changed", "Status changed"
        ASSIGNED = "assigned", "Assignment changed"
        NOTE = "note_added", "Note added"
        FINDING_ADDED = "finding_added", "Finding recorded"
        FINDING_UPDATED = "finding_updated", "Finding updated"
        REMEDIATION_ADDED = "remediation_added", "Remediation added"
        REMEDIATION_UPDATED = "remediation_updated", "Remediation updated"
        LINKED = "linked", "Item linked"
        UNLINKED = "unlinked", "Item unlinked"
        REPORT = "report_generated", "Report generated"

    case = models.ForeignKey(InvestigationCase, on_delete=models.CASCADE, related_name="events")
    timestamp = models.DateTimeField(default=timezone.now, editable=False, db_index=True)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    actor_label = models.CharField(max_length=150, blank=True)
    kind = models.CharField(max_length=24, choices=Kind.choices)
    detail = models.TextField(blank=True, max_length=1000)

    objects = AppendOnlyQuerySet.as_manager()

    class Meta:
        ordering = ["timestamp", "id"]
        indexes = [models.Index(fields=["case", "id"])]

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise AuditImmutableError("Case timeline entries cannot be modified.")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise AuditImmutableError("Case timeline entries cannot be deleted.")
