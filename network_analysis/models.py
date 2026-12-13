from __future__ import annotations

from django.conf import settings
from django.db import models
from django.utils import timezone

from forensics.models import EvidenceItem
from scanner.models import Severity


class NetworkImport(models.Model):
    """One imported Nmap XML or PCAP file and its parsed summary.

    The imported file itself is not kept. To preserve a capture as evidence, upload it to the
    Evidence Vault and analyse it from there.
    """

    class Kind(models.TextChoices):
        NMAP = "nmap", "Nmap XML"
        PCAP = "pcap", "Packet capture"

    class Source(models.TextChoices):
        UPLOAD = "upload", "Uploaded for analysis"
        VAULT = "vault", "From the Evidence Vault"

    kind = models.CharField(max_length=8, choices=Kind.choices, db_index=True)
    source = models.CharField(max_length=8, choices=Source.choices)
    original_filename = models.CharField(max_length=255)
    size = models.BigIntegerField()
    sha256 = models.CharField(max_length=64, db_index=True)
    evidence = models.ForeignKey(EvidenceItem, null=True, blank=True, on_delete=models.SET_NULL, related_name="network_imports")
    case_reference = models.CharField(max_length=100, blank=True, db_index=True)

    imported_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    imported_by_label = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now, db_index=True, editable=False)

    truncated = models.BooleanField(default=False)
    warnings = models.JSONField(default=list, blank=True)
    summary = models.JSONField(default=dict, blank=True)

    # Nmap
    scan_args = models.CharField(max_length=1000, blank=True)
    scanner_version = models.CharField(max_length=40, blank=True)
    scan_started = models.DateTimeField(null=True, blank=True)
    scan_finished = models.DateTimeField(null=True, blank=True)
    hosts_up = models.IntegerField(null=True, blank=True)
    hosts_down = models.IntegerField(null=True, blank=True)

    # PCAP
    capture_format = models.CharField(max_length=10, blank=True)
    first_packet = models.DateTimeField(null=True, blank=True)
    last_packet = models.DateTimeField(null=True, blank=True)
    packet_count = models.BigIntegerField(null=True, blank=True)
    byte_count = models.BigIntegerField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at", "-id"]

    def __str__(self) -> str:
        return f"Import #{self.pk} {self.original_filename}"

    @property
    def import_id(self) -> str:
        return f"NA-{self.pk:05d}"


class NmapHost(models.Model):
    network_import = models.ForeignKey(NetworkImport, on_delete=models.CASCADE, related_name="hosts")
    address = models.CharField(max_length=64, db_index=True)
    addr_type = models.CharField(max_length=8)
    state = models.CharField(max_length=20, db_index=True)
    hostname = models.CharField(max_length=255, blank=True)
    mac = models.CharField(max_length=32, blank=True)
    vendor = models.CharField(max_length=80, blank=True)
    os_name = models.CharField(max_length=120, blank=True)
    os_accuracy = models.PositiveSmallIntegerField(null=True, blank=True)
    open_ports = models.PositiveIntegerField(default=0)
    top_severity = models.SmallIntegerField(default=-1, db_index=True, help_text="-1 means no findings.")

    class Meta:
        ordering = ["-top_severity", "address"]
        indexes = [models.Index(fields=["network_import", "address"])]

    def __str__(self) -> str:
        return self.address

    @property
    def risk_slug(self) -> str:
        return Severity(self.top_severity).name.lower() if self.top_severity >= 0 else ""

    @property
    def risk_label(self) -> str:
        return Severity(self.top_severity).label if self.top_severity >= 0 else "None"


class NmapPort(models.Model):
    host = models.ForeignKey(NmapHost, on_delete=models.CASCADE, related_name="ports")
    port = models.PositiveIntegerField()
    protocol = models.CharField(max_length=10)
    state = models.CharField(max_length=30, db_index=True)
    reason = models.CharField(max_length=40, blank=True)
    service = models.CharField(max_length=60, blank=True, db_index=True)
    product = models.CharField(max_length=100, blank=True)
    version = models.CharField(max_length=60, blank=True)
    extrainfo = models.CharField(max_length=120, blank=True)
    tunnel = models.CharField(max_length=20, blank=True)
    cpe = models.JSONField(default=list, blank=True)
    scripts = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ["protocol", "port"]


class NetworkFinding(models.Model):
    network_import = models.ForeignKey(NetworkImport, on_delete=models.CASCADE, related_name="findings")
    rule_id = models.CharField(max_length=50, db_index=True)
    title = models.CharField(max_length=200)
    severity = models.PositiveSmallIntegerField(choices=Severity.choices, db_index=True)
    host = models.CharField(max_length=64, blank=True)
    subject = models.CharField(max_length=200)
    evidence = models.TextField()
    rationale = models.TextField()
    recommendation = models.TextField()

    class Meta:
        ordering = ["-severity", "rule_id", "subject"]

    @property
    def severity_slug(self) -> str:
        return Severity(self.severity).name.lower()


class PcapConversation(models.Model):
    network_import = models.ForeignKey(NetworkImport, on_delete=models.CASCADE, related_name="conversations")
    proto = models.CharField(max_length=10, db_index=True)
    a_ip = models.CharField(max_length=64, db_index=True)
    b_ip = models.CharField(max_length=64, db_index=True)
    a_port = models.PositiveIntegerField(null=True, blank=True)
    b_port = models.PositiveIntegerField(null=True, blank=True)
    packets = models.PositiveIntegerField()
    bytes = models.BigIntegerField()
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()

    class Meta:
        ordering = ["-bytes", "id"]
