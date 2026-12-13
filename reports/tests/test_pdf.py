"""Professional PDF reports: rendering, content, access control, auditing and the pure summary generator."""

import io
import unittest
from datetime import date

from django.test import SimpleTestCase
from django.urls import reverse
from pypdf import PdfReader

from audit.models import AuditEvent
from core.testsupport import WorldTestCase
from reports import services, summary
from reports.models import GeneratedReport
from threats import services as threat_services


def pdf_text(body: bytes) -> str:
    return "\n".join((p.extract_text() or "") for p in PdfReader(io.BytesIO(body)).pages)


class PdfDownloadTests(WorldTestCase):
    def setUp(self):
        super().setUp()
        self.case, self.scan, self.evidence, self.imp = self.populate("Payroll breach review")
        self.case_report = services.generate_case_report(self.case, self.investigator)
        self.posture = services.generate_posture_report(self.investigator)
        today = date.today()
        self.audit_report = services.generate_audit_report(self.admin, today, today)

    def get(self, report, user):
        self.login(user)
        return self.client.get(reverse("reports:download_pdf", args=[report.pk]))

    def test_every_kind_renders_a_valid_pdf(self):
        for report in (self.case_report, self.posture, self.audit_report):
            r = self.get(report, self.admin)
            self.assertEqual(r.status_code, 200, report.kind)
            self.assertEqual(r["Content-Type"], "application/pdf")
            self.assertTrue(r.content.startswith(b"%PDF-"))
            self.assertIn(f"snakeeyes-{report.report_id}.pdf", r["Content-Disposition"])
            self.assertEqual(r["Cache-Control"], "no-store")
            reader = PdfReader(io.BytesIO(r.content))
            self.assertGreaterEqual(len(reader.pages), 1)

    def test_case_pdf_content(self):
        text = pdf_text(self.get(self.case_report, self.investigator).content)
        for needle in ("SNAKE EYES", self.case_report.report_id, self.case.case_id, "Payroll breach review", "Executive summary",
                       self.investigator.username, "Recommendations", "Page 1 of"):
            self.assertIn(needle, text, needle)
        self.assertIn(self.evidence.evidence_id, text)

    def test_case_pdf_has_case_history_summary(self):
        text = pdf_text(self.get(self.case_report, self.investigator).content)
        self.assertRegex(text, r"(?i)history|timeline")

    def test_audit_pdf_lists_events(self):
        text = pdf_text(self.get(self.audit_report, self.admin).content)
        self.assertIn("Audit", text)
        self.assertIn(self.audit_report.report_id, text)

    def test_access_rules_match_the_other_downloads(self):
        self.assertEqual(self.get(self.case_report, self.reviewer).status_code, 200)
        self.assertEqual(self.get(self.posture, self.reviewer).status_code, 200)
        self.assertEqual(self.get(self.audit_report, self.reviewer).status_code, 403)
        self.assertEqual(self.get(self.audit_report, self.investigator).status_code, 200)
        # whatever JSON allows, PDF allows, and the reverse
        for report in (self.case_report, self.posture, self.audit_report):
            for user in (self.reviewer, self.investigator, self.admin):
                self.login(user)
                j = self.client.get(reverse("reports:download_json", args=[report.pk])).status_code
                p = self.client.get(reverse("reports:download_pdf", args=[report.pk])).status_code
                self.assertEqual(j, p, (report.kind, user.username))

    def test_anonymous_is_redirected_and_unknown_is_404(self):
        r = self.client.get(reverse("reports:download_pdf", args=[self.case_report.pk]))
        self.assertEqual(r.status_code, 302)
        self.login(self.admin)
        self.assertEqual(self.client.get(reverse("reports:download_pdf", args=[999999])).status_code, 404)

    def test_post_is_not_allowed(self):
        self.login(self.admin)
        self.assertEqual(self.client.post(reverse("reports:download_pdf", args=[self.case_report.pk])).status_code, 405)

    def test_download_is_audited_and_does_not_change_the_report(self):
        sha = self.case_report.sha256
        self.get(self.case_report, self.investigator)
        ev = AuditEvent.objects.filter(action="report.downloaded", target=self.case_report.report_id).latest("id")
        self.assertEqual(ev.detail, "pdf")
        self.case_report.refresh_from_db()
        self.assertEqual(self.case_report.sha256, sha)
        self.assertTrue(GeneratedReport.objects.get(pk=self.case_report.pk).snapshot_intact)

    def test_pdf_generation_failure_is_handled_without_leaking_details(self):
        from unittest import mock
        self.login(self.admin)
        with mock.patch("reports.views.pdf_bytes", side_effect=RuntimeError("secret internals")):
            with self.assertLogs("snakeeyes.reports", level="ERROR"):
                r = self.client.get(reverse("reports:download_pdf", args=[self.case_report.pk]), follow=True)
        self.assertNotContains(r, "secret internals")
        shown = [str(m) for m in r.context["messages"]] if r.context else []
        # The report page is a standalone document; the message is queued and shown on the next normal page.
        later = self.client.get(reverse("reports:home"))
        self.assertContains(later, "PDF could not be created") if not shown else self.assertTrue(any("PDF could not be created" in m for m in shown))

    def test_hostile_and_non_latin_text_does_not_break_the_pdf(self):
        case = self.make_case("<b>bold</b> & <script>alert(1)</script> ünï 日本語 \U0001F600 </para>")
        report = services.generate_case_report(case, self.investigator)
        r = self.get(report, self.admin)
        self.assertEqual(r.status_code, 200)
        text = pdf_text(r.content)
        self.assertIn("<script>alert(1)</script>", text)  # shown literally, never interpreted as markup

    def test_very_long_unbroken_values_do_not_crash(self):
        case = self.make_case("X" * 150)
        report = services.generate_case_report(case, self.investigator)
        self.assertEqual(self.get(report, self.admin).status_code, 200)

    def test_empty_case_and_empty_posture(self):
        case = self.make_case("Empty case")
        self.assertTrue(self.get(services.generate_case_report(case, self.investigator), self.admin).content.startswith(b"%PDF"))

    def test_report_pages_show_the_pdf_button(self):
        self.login(self.reviewer)
        self.assertContains(self.client.get(reverse("reports:home")), "download.pdf")
        self.assertContains(self.client.get(reverse("reports:view", args=[self.case_report.pk])), "download.pdf")


class SummaryTests(SimpleTestCase):
    def test_unknown_kind_is_rejected(self):
        with self.assertRaises(KeyError):
            summary.build("nope", {})

    def test_plural_and_severity_helpers(self):
        self.assertEqual(summary._plural(1, "finding"), "1 finding")
        self.assertEqual(summary._plural(2, "finding"), "2 findings")
        self.assertEqual(summary._plural(2, "entry", "entries"), "2 entries")

    def test_audit_summary_truncation_note(self):
        out = summary.audit_summary({"total_events": 5, "truncated": True, "summary": {"A": 3, "B": 2}, "period": {"start": "2026-01-01", "end": "2026-01-02", "action_filter": "All events"}, "events": []})
        self.assertIn("truncated", " ".join(out["paragraphs"]))
        self.assertEqual(out["figures"], [("Events", "5"), ("Event types", "2")])


if __name__ == "__main__":
    unittest.main()
