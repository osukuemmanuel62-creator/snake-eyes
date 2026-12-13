from __future__ import annotations

from django.conf import settings
from django.db import models
from django.utils import timezone


class Notification(models.Model):
    """An internal message for one user. Only ``read_at`` ever changes after creation."""

    class Kind(models.TextChoices):
        CASE_ASSIGNED = "case_assigned", "Case assigned"
        CASE_UPDATED = "case_updated", "Case updated"
        EVIDENCE_ATTACHED = "evidence_attached", "Evidence attached"
        REPORT_GENERATED = "report_generated", "Report generated"
        IMPORTANT = "important", "Important event"
        THREAT = "threat", "Threat update"

    class Level(models.TextChoices):
        INFO = "info", "Info"
        WARNING = "warning", "Warning"
        CRITICAL = "critical", "Critical"

    recipient = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="notifications")
    kind = models.CharField(max_length=20, choices=Kind.choices, db_index=True)
    level = models.CharField(max_length=10, choices=Level.choices, default=Level.INFO)
    title = models.CharField(max_length=200)
    message = models.CharField(max_length=500, blank=True)
    url = models.CharField(max_length=200, blank=True, help_text="Internal path only, such as /cases/3/.")
    actor_label = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now, editable=False, db_index=True)
    read_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        indexes = [models.Index(fields=["recipient", "read_at", "-created_at"])]

    def __str__(self) -> str:
        return f"{self.recipient_id}: {self.title}"

    @property
    def is_read(self) -> bool:
        return self.read_at is not None

    @property
    def tone(self) -> str:
        return {"info": "info", "warning": "warn", "critical": "danger"}[self.level]
