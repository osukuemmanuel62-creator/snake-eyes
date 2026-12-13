from __future__ import annotations

from django.conf import settings
from django.db import models
from django.utils import timezone

from cases.models import InvestigationCase

from . import snapshot


class ReportImmutableError(Exception):
    """Generated reports are records: they cannot be edited or deleted."""


class NoDeleteQuerySet(models.QuerySet):
    def update(self, **kwargs):
        raise ReportImmutableError("Generated reports cannot be modified.")

    def delete(self):
        raise ReportImmutableError("Generated reports cannot be deleted.")


class GeneratedReport(models.Model):
    """A saved snapshot of a report. The data is fixed at generation time and hashed."""

    class Kind(models.TextChoices):
        CASE = "case", "Case report"
        POSTURE = "posture", "Security posture summary"
        AUDIT = "audit", "Audit log report"

    kind = models.CharField(max_length=10, choices=Kind.choices, db_index=True)
    title = models.CharField(max_length=200)
    snapshot = models.JSONField()
    sha256 = models.CharField(max_length=64)
    parameters = models.JSONField(default=dict, blank=True)
    case = models.ForeignKey(InvestigationCase, null=True, blank=True, on_delete=models.SET_NULL, related_name="reports")
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    created_by_label = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now, db_index=True, editable=False)

    objects = NoDeleteQuerySet.as_manager()

    class Meta:
        ordering = ["-created_at", "-id"]

    def __str__(self) -> str:
        return f"{self.report_id} {self.title}"

    @property
    def report_id(self) -> str:
        return f"RP-{self.created_at.year}-{self.pk:04d}" if self.pk else "RP-pending"

    @property
    def snapshot_intact(self) -> bool:
        """True if the stored snapshot still matches the hash taken when it was generated."""
        return snapshot.verify(self.snapshot, self.sha256)

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise ReportImmutableError("Generated reports cannot be modified.")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise ReportImmutableError("Generated reports cannot be deleted.")
