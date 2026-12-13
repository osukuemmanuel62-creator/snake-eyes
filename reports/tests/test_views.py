"""Django integration tests for generated reports."""

import json
import shutil
import tempfile
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from accounts.models import Role, User
from audit import services as audit_services
from audit.models import AuditAction, AuditEvent
from cases import services as case_services
from cases.models import CaseEvent
from forensics import services as forensic_services
from network_analysis.models import NetworkFinding, NetworkImport
from reports import services, snapshot
from reports.models import GeneratedReport, ReportImmutableError
from scanner.models import Finding, Scan, Severity

PASSWORD = "Str0ng-Pass-Phrase!42"


def make_user(name, role):
    return User.objects.create_user(name, password=PASSWORD, role=role)


class ReportTestCase(TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self._tmp, True)
        override = override_settings(EVIDENCE_ROOT=Path(self._tmp) / "vault")
        override.enable()
        self.addCleanup(override.disable)
        self.admin = make_user("admin1", Role.ADMIN)
        self.investigator = make_user("inv1", Role.INVESTIGATOR)
        self.reviewer = make_user("rev1", Role.REVIEWER)
        self.client.force_login(self.investigator)

    def populate(self):
        """Create a little of everything so the reports have real content."""
        scan = Scan.objects.create(requested_by=self.investigator, requested_by_label="inv1", requested_url="https://example.com/", host="example.com",
                                   final_url="https://example.com/", status=Scan.Status.COMPLETED, http_status=200, started_at=timezone.now())
        Finding.objects.create(scan=scan, check_id="hdr.csp", title="CSP missing", severity=Severity.MEDIUM, description="d", impact="i", remediation="Add CSP")
        Finding.objects.create(scan=scan, check_id="https.used", title="No HTTPS", severity=Severity.HIGH, description="d", impact="i", remediation="Use TLS")
        evidence = forensic_services.ingest_upload(self.investigator, SimpleUploadedFile("note.txt", b"evidence body"))
        imp = NetworkImport.objects.create(kind="nmap", source="upload", original_filename="scan.xml", size=5, sha256="b" * 64, imported_by=self.investigator,
                                           imported_by_label="inv1", hosts_up=1)
        NetworkFinding.objects.create(network_import=imp, rule_id="svc.telnet", title="Telnet", severity=Severity.HIGH, subject="10.0.0.1:23/tcp",
                                      evidence="e", rationale="r", recommendation="Disable telnet")
        case = case_services.create_case(self.investigator, title="Case <b>one</b>", description="Desc", priority=3, assigned_to=self.investigator)
        for kind, obj in (("scan", scan), ("evidence", evidence), ("network", imp)):
            case_services.link_item(case, self.investigator, kind, obj)
        case_services.add_note(case, self.investigator, "A note")
        finding = case_services.add_finding(case, self.investigator, title="Root cause", severity=3, description="Weak config")
        case_services.add_remediation(case, self.investigator, title="Fix config", details="Steps", finding=finding, owner=self.investigator,
                                      due_date=timezone.now().date() - timedelta(days=2))
        return case, scan, evidence, imp


class GenerationTests(ReportTestCase):
    def test_posture_report_uses_real_data_and_is_hashed(self):
        self.populate()
        resp = self.client.post(reverse("reports:generate_posture"))
        report = GeneratedReport.objects.get()
        self.assertRedirects(resp, reverse("reports:view", args=[report.pk]))
        data = report.snapshot
        self.assertEqual(data["scanner"]["targets_assessed"], 1)
        self.assertEqual((data["scanner"]["latest_scan_totals"]["High"], data["scanner"]["latest_scan_totals"]["Medium"]), (1, 1))
        self.assertEqual(data["scanner"]["targets"][0]["serious_findings"], ["No HTTPS"])
        self.assertEqual((data["evidence"]["total"], data["evidence"]["verified"]), (1, 1))
        self.assertEqual((data["network"]["imports"], data["network"]["medium_or_higher_findings"]), (1, 1))
        self.assertEqual(data["cases"]["active"], 1)
        self.assertEqual(data["cases"]["urgent_open"][0]["priority"], "High")
        self.assertEqual(len(data["cases"]["overdue_remediation"]), 1)
        self.assertEqual(report.sha256, snapshot.digest(report.snapshot))
        self.assertTrue(report.snapshot_intact)
        self.assertRegex(report.report_id, r"^RP-\d{4}-\d{4}$")
        self.assertTrue(AuditEvent.objects.filter(action=AuditAction.REPORT_GENERATED, target=report.report_id).exists())

    def test_empty_system_still_produces_a_valid_report(self):
        self.client.post(reverse("reports:generate_posture"))
        data = GeneratedReport.objects.get().snapshot
        self.assertEqual((data["scanner"]["total_scans"], data["evidence"]["total"], data["network"]["imports"], data["cases"]["total"]), (0, 0, 0, 0))

    def test_case_report_contains_everything_about_the_case(self):
        case, scan, evidence, imp = self.populate()
        self.client.post(reverse("reports:generate_case", args=[case.pk]))
        report = GeneratedReport.objects.get()
        data = report.snapshot
        self.assertEqual((data["case"]["id"], data["case"]["title"], data["case"]["priority"]), (case.case_id, "Case <b>one</b>", "High"))
        self.assertEqual(data["scans"][0]["host"], "example.com")
        self.assertEqual({f["title"] for f in data["scans"][0]["findings"]}, {"CSP missing", "No HTTPS"})
        self.assertEqual(data["evidence"][0]["sha256"], evidence.sha256)
        self.assertTrue(data["evidence"][0]["custody_chain_intact"])
        self.assertEqual(data["network_imports"][0]["findings"][0]["title"], "Telnet")
        self.assertEqual(data["related_finding_counts"]["High"], 2)
        self.assertEqual(data["case_findings"][0]["title"], "Root cause")
        self.assertEqual((data["remediation"][0]["recommendation"], data["remediation"][0]["overdue"]), ("Fix config", True))
        self.assertEqual(data["notes"][0]["body"], "A note")
        self.assertEqual(data["timeline"][0]["event"], "Case created")
        self.assertEqual(report.case, case)
        self.assertTrue(case.events.filter(kind=CaseEvent.Kind.REPORT, detail__contains=report.report_id).exists())

    def test_case_report_can_be_generated_for_a_closed_case(self):
        case, *_ = self.populate()
        case_services.change_status(case, self.investigator, "closed", "All done")
        self.client.post(reverse("reports:generate_case", args=[case.pk]))
        self.assertEqual(GeneratedReport.objects.get().snapshot["case"]["resolution"], "All done")

    def test_case_report_from_the_reports_page(self):
        case, *_ = self.populate()
        self.client.post(reverse("reports:generate_case_select"), {"case": case.pk})
        self.assertEqual(GeneratedReport.objects.get().case, case)
        resp = self.client.post(reverse("reports:generate_case_select"), {"case": 99999}, follow=True)
        self.assertContains(resp, "valid choice")
        self.assertEqual(GeneratedReport.objects.count(), 1)

    def test_audit_report(self):
        audit_services.record(AuditAction.LOGIN_FAILED, actor_label="mallory")
        audit_services.record(AuditAction.LOGIN, actor=self.admin)
        today = timezone.now().date().isoformat()
        self.client.post(reverse("reports:generate_audit"), {"start": today, "end": today, "action": ""})
        data = GeneratedReport.objects.get().snapshot
        self.assertGreaterEqual(data["total_events"], 2)
        self.assertIn("Failed sign-in", data["summary"])
        self.assertTrue(any(e["actor"] == "mallory" for e in data["events"]))
        self.client.post(reverse("reports:generate_audit"), {"start": today, "end": today, "action": AuditAction.LOGIN_FAILED})
        filtered = GeneratedReport.objects.first().snapshot
        self.assertEqual({e["action"] for e in filtered["events"]}, {"Failed sign-in"})
        self.assertEqual(filtered["period"]["action_filter"], "Failed sign-in")

    def test_audit_report_period_rules(self):
        today = timezone.now().date()
        for start, end in ((today, today - timedelta(days=1)), (today - timedelta(days=400), today)):
            self.client.post(reverse("reports:generate_audit"), {"start": start.isoformat(), "end": end.isoformat(), "action": ""})
        self.assertEqual(GeneratedReport.objects.count(), 0)
        resp = self.client.post(reverse("reports:generate_audit"), {"start": "garbage", "end": "", "action": "x"}, follow=True)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(GeneratedReport.objects.count(), 0)

    def test_audit_report_row_cap(self):
        for _ in range(5):
            audit_services.record(AuditAction.LOGIN_FAILED, actor_label="x")
        today = timezone.now().date().isoformat()
        with patch("reports.builders.MAX_ROWS", 3):
            self.client.post(reverse("reports:generate_audit"), {"start": today, "end": today, "action": AuditAction.LOGIN_FAILED})
        data = GeneratedReport.objects.get().snapshot
        self.assertEqual((len(data["events"]), data["truncated"], data["total_events"]), (3, True, 5))

    def test_reviewers_cannot_generate(self):
        case, *_ = self.populate()
        self.client.force_login(self.reviewer)
        today = timezone.now().date().isoformat()
        self.assertEqual(self.client.post(reverse("reports:generate_posture")).status_code, 403)
        self.assertEqual(self.client.post(reverse("reports:generate_case", args=[case.pk])).status_code, 403)
        self.assertEqual(self.client.post(reverse("reports:generate_case_select"), {"case": case.pk}).status_code, 403)
        self.assertEqual(self.client.post(reverse("reports:generate_audit"), {"start": today, "end": today}).status_code, 403)
        self.assertEqual(GeneratedReport.objects.count(), 0)

    def test_generation_requires_post_login_and_csrf(self):
        self.assertEqual(self.client.get(reverse("reports:generate_posture")).status_code, 405)
        self.assertEqual(Client().post(reverse("reports:generate_posture")).status_code, 302)
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.investigator)
        self.assertEqual(strict.post(reverse("reports:generate_posture")).status_code, 403)

    def test_unrepresentable_data_is_refused_cleanly(self):
        with patch("reports.builders.build_posture_report", return_value={"title": "t", "bad": {1, 2}}):
            with self.assertRaises(services.ReportError):
                services.generate_posture_report(self.investigator)
        self.assertEqual(GeneratedReport.objects.count(), 0)


class ViewingAndDownloadTests(ReportTestCase):
    def setUp(self):
        super().setUp()
        self.case, *_ = self.populate()
        self.case_report = services.generate_case_report(self.case, self.investigator)
        self.posture = services.generate_posture_report(self.investigator)
        today = timezone.now().date()
        self.audit = services.generate_audit_report(self.admin, today, today)

    def test_view_shows_the_report_with_integrity_status(self):
        page = self.client.get(reverse("reports:view", args=[self.case_report.pk]))
        self.assertContains(page, "Case report")
        self.assertContains(page, "stored snapshot matches this hash")
        self.assertContains(page, "data-print")
        self.assertContains(page, "Fix config")
        self.assertEqual(page["Cache-Control"], "no-store")
        self.assertContains(self.client.get(reverse("reports:view", args=[self.posture.pk])), "Security posture summary")

    def test_report_content_is_escaped(self):
        page = self.client.get(reverse("reports:view", args=[self.case_report.pk]))
        self.assertNotContains(page, "Case <b>one</b>")
        self.assertContains(page, "Case &lt;b&gt;one&lt;/b&gt;")

    def test_tampering_with_a_stored_snapshot_is_detected(self):
        self.assertTrue(self.posture.snapshot_intact)
        with connection.cursor() as cursor:
            cursor.execute("UPDATE reports_generatedreport SET snapshot = %s WHERE id = %s", ['{"title": "forged"}', self.posture.pk])
        self.posture.refresh_from_db()
        self.assertFalse(self.posture.snapshot_intact)
        page = self.client.get(reverse("reports:view", args=[self.posture.pk]))
        self.assertContains(page, "no longer matches this hash")

    def test_html_download(self):
        resp = self.client.get(reverse("reports:download_html", args=[self.case_report.pk]))
        self.assertIn(f"snakeeyes-{self.case_report.report_id}.html", resp["Content-Disposition"])
        self.assertContains(resp, self.case_report.sha256)
        self.assertNotContains(resp, "data-print")  # no toolbar in the downloaded copy
        self.assertTrue(AuditEvent.objects.filter(action=AuditAction.REPORT_DOWNLOADED, detail="html").exists())

    def test_json_download_is_verifiable(self):
        resp = self.client.get(reverse("reports:download_json", args=[self.case_report.pk]))
        document = json.loads(resp.content)
        self.assertEqual(document["report_id"], self.case_report.report_id)
        self.assertTrue(snapshot.verify(document["data"], document["sha256_of_data"]))
        document["data"]["case"]["title"] = "altered"
        self.assertFalse(snapshot.verify(document["data"], document["sha256_of_data"]))

    def test_reviewers_can_read_case_and_posture_reports_but_not_audit_reports(self):
        self.client.force_login(self.reviewer)
        for report in (self.case_report, self.posture):
            for name in ("view", "download_html", "download_json"):
                self.assertEqual(self.client.get(reverse(f"reports:{name}", args=[report.pk])).status_code, 200, (report.kind, name))
        for name in ("view", "download_html", "download_json"):
            self.assertEqual(self.client.get(reverse(f"reports:{name}", args=[self.audit.pk])).status_code, 403, name)
        listing = self.client.get(reverse("reports:home"))
        self.assertNotContains(listing, self.audit.report_id)
        self.assertContains(listing, self.case_report.report_id)
        self.assertNotContains(listing, "Generate summary")

    def test_investigators_can_open_audit_reports(self):
        self.assertEqual(self.client.get(reverse("reports:view", args=[self.audit.pk])).status_code, 200)

    def test_anonymous_is_redirected_everywhere(self):
        for name in ("view", "download_html", "download_json"):
            self.assertEqual(Client().get(reverse(f"reports:{name}", args=[self.posture.pk])).status_code, 302)
        self.assertEqual(Client().get(reverse("reports:home")).status_code, 302)

    def test_missing_report_is_404(self):
        self.assertEqual(self.client.get(reverse("reports:view", args=[99999])).status_code, 404)

    def test_home_lists_and_filters(self):
        listing = lambda **q: {r.pk for r in self.client.get(reverse("reports:home"), q).context["reports"]}  # noqa: E731
        self.assertEqual(listing(), {self.case_report.pk, self.posture.pk, self.audit.pk})
        self.assertEqual(listing(kind="posture"), {self.posture.pk})
        self.assertEqual(listing(case=str(self.case.pk)), {self.case_report.pk})
        self.assertEqual(self.client.get(reverse("reports:home"), {"kind": "'; DROP", "case": "x"}).status_code, 200)


class ImmutabilityTests(ReportTestCase):
    def test_generated_reports_cannot_be_changed_or_deleted(self):
        report = services.generate_posture_report(self.investigator)
        report.title = "edited"
        with self.assertRaises(ReportImmutableError):
            report.save()
        with self.assertRaises(ReportImmutableError):
            report.delete()
        with self.assertRaises(ReportImmutableError):
            GeneratedReport.objects.all().update(title="x")
        with self.assertRaises(ReportImmutableError):
            GeneratedReport.objects.all().delete()
        self.assertEqual(GeneratedReport.objects.count(), 1)

    def test_a_report_is_a_fixed_snapshot_not_a_live_view(self):
        report = services.generate_posture_report(self.investigator)
        Scan.objects.create(requested_by=self.investigator, requested_url="https://later.test/", host="later.test", status=Scan.Status.COMPLETED)
        report.refresh_from_db()
        self.assertEqual(report.snapshot["scanner"]["total_scans"], 0)  # data added afterwards does not change an existing report
        self.assertTrue(report.snapshot_intact)
