from __future__ import annotations

from django.conf import settings
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.utils import timezone

from .netguard import TargetRule


class Severity(models.IntegerChoices):
    INFO = 0, "Informational"
    LOW = 1, "Low"
    MEDIUM = 2, "Medium"
    HIGH = 3, "High"
    CRITICAL = 4, "Critical"


class AuthorizedTarget(models.Model):
    """An allowlist entry. The scanner may only contact hosts that match an active entry."""

    pattern = models.CharField(
        max_length=255,
        unique=True,
        help_text="Host name (example.com), wildcard for subdomains only (*.example.com) or an exact IP address.",
    )
    description = models.CharField(max_length=200, help_text="What is this target? For example: Staging web server.")
    authorization_note = models.TextField(
        help_text="Who authorized testing, and how (name, ticket or contract reference, date). Required."
    )
    port = models.PositiveIntegerField(
        null=True,
        blank=True,
        validators=[MinValueValidator(1), MaxValueValidator(65535)],
        help_text="Optional extra port to allow besides 80 and 443 (for example 8000 for a lab server).",
    )
    allow_lab = models.BooleanField(
        "Local lab target",
        default=False,
        help_text="Permit loopback/private addresses for this exact entry. Only works when SCANNER_LAB_MODE=True in .env.",
    )
    is_active = models.BooleanField(default=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(default=timezone.now, editable=False)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["pattern"]

    def __str__(self) -> str:
        return self.pattern

    @property
    def rule(self) -> TargetRule:
        return TargetRule(pattern=self.pattern, port=self.port, allow_lab=self.allow_lab, id=self.pk)


class Scan(models.Model):
    class Status(models.TextChoices):
        RUNNING = "running", "Running"
        COMPLETED = "completed", "Completed"
        FAILED = "failed", "Failed"

    requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="scans"
    )
    requested_by_label = models.CharField(max_length=150, blank=True)
    target = models.ForeignKey(AuthorizedTarget, null=True, blank=True, on_delete=models.SET_NULL, related_name="scans")

    created_at = models.DateTimeField(default=timezone.now, db_index=True, editable=False)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.RUNNING, db_index=True)
    error_message = models.CharField(max_length=300, blank=True)

    requested_url = models.URLField(max_length=2100)
    host = models.CharField(max_length=255, db_index=True)
    final_url = models.URLField(max_length=2100, blank=True)
    http_status = models.PositiveSmallIntegerField(null=True, blank=True)
    response_time_ms = models.PositiveIntegerField(null=True, blank=True)
    https_used = models.BooleanField(null=True, blank=True)

    redirect_chain = models.JSONField(default=list, blank=True)
    response_headers = models.JSONField(default=list, blank=True)
    tls_info = models.JSONField(default=dict, blank=True)
    checks = models.JSONField(default=list, blank=True)
    notes = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        indexes = [models.Index(fields=["host", "-created_at"])]

    def __str__(self) -> str:
        return f"Scan #{self.pk} {self.host}"

    @property
    def severity_counts(self) -> dict[str, int]:
        """Counts per severity name, in descending order of severity."""
        counts = {label: 0 for value, label in reversed(Severity.choices)}
        for finding in self.findings.all():
            counts[finding.get_severity_display()] += 1
        return counts

    @property
    def top_severity(self) -> int | None:
        severities = [f.severity for f in self.findings.all()]
        return max(severities) if severities else None


class Finding(models.Model):
    scan = models.ForeignKey(Scan, on_delete=models.CASCADE, related_name="findings")
    check_id = models.CharField(max_length=50, db_index=True)
    subject = models.CharField(max_length=200, blank=True, help_text="For example a cookie name.")
    title = models.CharField(max_length=200)
    severity = models.PositiveSmallIntegerField(choices=Severity.choices, db_index=True)
    description = models.TextField()
    impact = models.TextField()
    remediation = models.TextField()
    evidence = models.TextField(blank=True)
    reproduce = models.TextField(blank=True)

    class Meta:
        ordering = ["-severity", "check_id", "subject"]
        indexes = [models.Index(fields=["scan", "-severity"])]

    def __str__(self) -> str:
        return f"{self.get_severity_display()}: {self.title}"

    @property
    def key(self) -> str:
        """Identity used to match the same finding across scans."""
        return f"{self.check_id}|{self.subject}"

    @property
    def severity_slug(self) -> str:
        return Severity(self.severity).name.lower()
