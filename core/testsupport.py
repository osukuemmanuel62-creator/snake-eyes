"""Shared fixtures for the Phase 6 tests (users, a temporary evidence vault, and a case with real linked records)."""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.utils import timezone

from accounts.models import Role, User
from cases import services as case_services
from forensics import services as forensic_services
from network_analysis.models import NetworkFinding, NetworkImport
from scanner.models import Finding, Scan, Severity

PASSWORD = "Str0ng-Pass-Phrase!42"


def make_user(name, role, **extra):
    return User.objects.create_user(name, password=PASSWORD, role=role, **extra)


class WorldTestCase(TestCase):
    """Four users and a temporary evidence vault. ``populate`` adds linked scan, evidence, network import and case."""

    def setUp(self):
        self._tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self._tmp, True)
        override = override_settings(EVIDENCE_ROOT=Path(self._tmp) / "vault", BACKUP_ROOT=Path(self._tmp) / "backups")
        override.enable()
        self.addCleanup(override.disable)
        self.admin = make_user("admin1", Role.ADMIN)
        self.investigator = make_user("inv1", Role.INVESTIGATOR)
        self.other = make_user("inv2", Role.INVESTIGATOR)
        self.reviewer = make_user("rev1", Role.REVIEWER)

    def login(self, user):
        self.client.force_login(user)
        return user

    def make_scan(self, host="example.com", severities=(Severity.HIGH, Severity.MEDIUM), user=None):
        user = user or self.investigator
        scan = Scan.objects.create(requested_by=user, requested_by_label=user.username, requested_url=f"https://{host}/", host=host,
                                   final_url=f"https://{host}/", status=Scan.Status.COMPLETED, http_status=200, started_at=timezone.now())
        for i, sev in enumerate(severities):
            Finding.objects.create(scan=scan, check_id=f"chk.{i}", title=f"Finding {i} on {host}", severity=sev, description="d", impact="i", remediation=f"Fix {i}")
        return scan

    def make_evidence(self, name="note.txt", data=b"evidence body", user=None):
        return forensic_services.ingest_upload(user or self.investigator, SimpleUploadedFile(name, data))

    def make_import(self, filename="scan.xml"):
        imp = NetworkImport.objects.create(kind="nmap", source="upload", original_filename=filename, size=5, sha256="b" * 64, imported_by=self.investigator,
                                           imported_by_label="inv1", hosts_up=1)
        NetworkFinding.objects.create(network_import=imp, rule_id="svc.telnet", title="Telnet exposed", severity=Severity.HIGH, subject="10.0.0.1:23/tcp",
                                      evidence="e", rationale="r", recommendation="Disable telnet")
        return imp

    def make_case(self, title="Suspicious upload", user=None, **kw):
        kw.setdefault("description", "Details")
        kw.setdefault("priority", 2)
        return case_services.create_case(user or self.investigator, title=title, **kw)

    def populate(self, title="Case one"):
        scan, evidence, imp = self.make_scan(), self.make_evidence(), self.make_import()
        case = self.make_case(title, assigned_to=self.investigator, priority=3)
        for kind, obj in (("scan", scan), ("evidence", evidence), ("network", imp)):
            case_services.link_item(case, self.investigator, kind, obj)
        case_services.add_note(case, self.investigator, "First note")
        case_services.add_finding(case, self.investigator, title="Exposed admin panel", severity=Severity.HIGH, description="Reachable from the internet")
        case_services.add_remediation(case, self.investigator, title="Restrict the admin panel", details="Allow-list the VPN", owner=self.investigator)
        return case, scan, evidence, imp
