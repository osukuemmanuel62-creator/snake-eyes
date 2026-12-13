"""Django integration tests for investigation cases."""

import shutil
import tempfile
from datetime import date, timedelta
from pathlib import Path

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from accounts.models import Role, User
from audit.models import AuditAction, AuditEvent, AuditImmutableError
from cases import services
from cases.models import CaseEvent, CaseFinding, CaseNote, CaseRemediation, InvestigationCase
from forensics import services as forensic_services
from forensics.models import CustodyAction
from network_analysis.models import NetworkFinding, NetworkImport
from scanner.models import Finding, Scan, Severity

PASSWORD = "Str0ng-Pass-Phrase!42"


def make_user(name, role):
    return User.objects.create_user(name, password=PASSWORD, role=role)


class CaseTestCase(TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self._tmp, True)
        override = override_settings(EVIDENCE_ROOT=Path(self._tmp) / "vault")
        override.enable()
        self.addCleanup(override.disable)
        self.admin = make_user("admin1", Role.ADMIN)
        self.investigator = make_user("inv1", Role.INVESTIGATOR)
        self.other = make_user("inv2", Role.INVESTIGATOR)
        self.reviewer = make_user("rev1", Role.REVIEWER)
        self.client.force_login(self.investigator)

    def new_case(self, title="Suspicious upload", user=None, **kw):
        kw.setdefault("description", "Details")
        kw.setdefault("priority", InvestigationCase.Priority.MEDIUM)
        return services.create_case(user or self.investigator, title=title, **kw)

    def url(self, name, case, *extra):
        return reverse(f"cases:{name}", args=[case.pk, *extra])

    def make_scan(self, host="example.com", severities=(Severity.HIGH, Severity.LOW)):
        scan = Scan.objects.create(requested_by=self.investigator, requested_by_label="inv1", requested_url=f"https://{host}/", host=host,
                                   final_url=f"https://{host}/", status=Scan.Status.COMPLETED, http_status=200, started_at=timezone.now())
        for i, sev in enumerate(severities):
            Finding.objects.create(scan=scan, check_id=f"c{i}", title=f"Finding {i}", severity=sev, description="d", impact="i", remediation="r")
        return scan

    def make_evidence(self, name="a.txt", data=b"evidence"):
        return forensic_services.ingest_upload(self.investigator, SimpleUploadedFile(name, data))

    def make_import(self):
        imp = NetworkImport.objects.create(kind="nmap", source="upload", original_filename="scan.xml", size=10, sha256="a" * 64,
                                           imported_by=self.investigator, imported_by_label="inv1")
        NetworkFinding.objects.create(network_import=imp, rule_id="svc.telnet", title="Telnet", severity=Severity.HIGH, subject="10.0.0.1:23/tcp",
                                      evidence="e", rationale="r", recommendation="x")
        return imp


class CreateAndListTests(CaseTestCase):
    def test_investigator_creates_a_case(self):
        resp = self.client.post(reverse("cases:create"), {"title": "  Phishing report ", "description": "Seen on 3 hosts", "priority": "3", "assigned_to": self.other.pk})
        case = InvestigationCase.objects.get()
        self.assertRedirects(resp, reverse("cases:detail", args=[case.pk]))
        self.assertEqual((case.title, case.priority, case.assigned_to, case.status, case.created_by_label), ("Phishing report", 3, self.other, "open", "inv1"))
        self.assertRegex(case.case_id, r"^CASE-\d{4}-\d{4}$")
        self.assertEqual(InvestigationCase.pk_from_case_id(case.case_id), case.pk)
        self.assertEqual(case.events.get().kind, CaseEvent.Kind.CREATED)
        self.assertTrue(AuditEvent.objects.filter(action=AuditAction.CASE_CREATED, target=case.case_id).exists())

    def test_validation(self):
        resp = self.client.post(reverse("cases:create"), {"title": "   ", "priority": "2"})
        self.assertTrue(resp.context["form"].errors.get("title"))
        resp = self.client.post(reverse("cases:create"), {"title": "x", "priority": "9"})
        self.assertTrue(resp.context["form"].errors.get("priority"))
        resp = self.client.post(reverse("cases:create"), {"title": "x", "priority": "2", "assigned_to": self.reviewer.pk})
        self.assertTrue(resp.context["form"].errors.get("assigned_to"))  # reviewers cannot own cases
        self.assertEqual(InvestigationCase.objects.count(), 0)

    def test_reviewer_and_anonymous_cannot_create(self):
        self.client.force_login(self.reviewer)
        self.assertEqual(self.client.get(reverse("cases:create")).status_code, 403)
        self.assertEqual(self.client.post(reverse("cases:create"), {"title": "x", "priority": "2"}).status_code, 403)
        self.assertEqual(Client().get(reverse("cases:create")).status_code, 302)
        self.assertEqual(InvestigationCase.objects.count(), 0)

    def test_create_requires_csrf_token(self):
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.investigator)
        self.assertEqual(strict.post(reverse("cases:create"), {"title": "x", "priority": "2"}).status_code, 403)

    def test_search_filter_and_sort(self):
        a = self.new_case("Alpha breach", priority=4, description="Ransomware note found")
        b = self.new_case("Beta phishing", priority=1, assigned_to=self.other)
        c = self.new_case("Gamma audit", priority=3)
        services.change_status(c, self.investigator, "in_progress")
        services.change_status(b, self.investigator, "closed", "Done")
        listing = lambda **q: [x.title for x in self.client.get(reverse("cases:list"), q).context["cases"]]  # noqa: E731
        self.assertEqual(len(listing()), 3)
        self.assertEqual(listing(q="ransomware"), ["Alpha breach"])
        self.assertEqual(listing(q=b.case_id), ["Beta phishing"])
        self.assertEqual(listing(status="closed"), ["Beta phishing"])
        self.assertEqual(set(listing(status="active")), {"Alpha breach", "Gamma audit"})
        self.assertEqual(listing(priority="4"), ["Alpha breach"])
        self.assertEqual(set(listing(assignee="none")), {"Alpha breach", "Gamma audit"})
        self.assertEqual(listing(assignee=str(self.other.pk)), ["Beta phishing"])
        self.assertEqual(listing(sort="priority", dir="desc"), ["Alpha breach", "Gamma audit", "Beta phishing"])
        self.assertEqual(listing(sort="priority", dir="asc"), ["Beta phishing", "Gamma audit", "Alpha breach"])
        self.assertEqual(listing(sort="title", dir="asc"), ["Alpha breach", "Beta phishing", "Gamma audit"])
        self.assertEqual(listing(sort="status", dir="asc"), ["Alpha breach", "Gamma audit", "Beta phishing"])  # open, in progress, closed
        self.assertEqual(self.client.get(reverse("cases:list"), {"sort": "'; DROP", "dir": "x", "status": "zz", "priority": "9", "assignee": "q"}).status_code, 200)

    def test_assigned_to_me_filter(self):
        self.new_case("Mine", assigned_to=self.investigator)
        self.new_case("Theirs", assigned_to=self.other)
        self.assertEqual([c.title for c in self.client.get(reverse("cases:list"), {"assignee": "me"}).context["cases"]], ["Mine"])

    def test_reviewer_can_view_but_sees_no_action_forms(self):
        case = self.new_case()
        self.client.force_login(self.reviewer)
        self.assertEqual(self.client.get(reverse("cases:list")).status_code, 200)
        page = self.client.get(self.url("detail", case))
        self.assertEqual(page.status_code, 200)
        self.assertNotContains(page, "Generate case report")
        self.assertNotContains(page, "Add note")

    def test_anonymous_is_redirected(self):
        case = self.new_case()
        for name in ("list", "detail"):
            args = [] if name == "list" else [case.pk]
            self.assertEqual(Client().get(reverse(f"cases:{name}", args=args)).status_code, 302)


class WorkflowTests(CaseTestCase):
    def setUp(self):
        super().setUp()
        self.case = self.new_case()

    def post(self, name, data, *extra):
        return self.client.post(self.url(name, self.case, *extra), data, follow=True)

    def test_status_changes_are_logged(self):
        resp = self.post("status", {"status": "in_progress"})
        self.assertContains(resp, "Status changed to In progress")
        self.case.refresh_from_db()
        self.assertEqual(self.case.status, "in_progress")
        self.assertTrue(self.case.events.filter(kind=CaseEvent.Kind.STATUS, detail__contains="open -> in_progress").exists())
        self.assertTrue(AuditEvent.objects.filter(action=AuditAction.CASE_UPDATED, detail__contains="status open -> in_progress").exists())

    def test_closing_needs_a_resolution_and_closed_cases_are_read_only(self):
        resp = self.post("status", {"status": "closed", "resolution": " "})
        self.assertContains(resp, "resolution")
        self.case.refresh_from_db()
        self.assertEqual(self.case.status, "open")
        self.post("status", {"status": "closed", "resolution": "Patched and verified."})
        self.case.refresh_from_db()
        self.assertEqual((self.case.status, self.case.resolution), ("closed", "Patched and verified."))
        self.assertIsNotNone(self.case.closed_at)
        for name, data in (("note", {"body": "late note"}), ("finding_add", {"title": "x", "severity": "2"}),
                           ("remediation_add", {"title": "x"}), ("assign", {"assignee": self.other.pk}), ("details", {"title": "new", "priority": "2"})):
            resp = self.post(name, data)
            self.assertContains(resp, "case is closed")
        self.assertEqual((self.case.notes.count(), self.case.case_findings.count(), self.case.remediations.count()), (0, 0, 0))
        page = self.client.get(self.url("detail", self.case))
        self.assertContains(page, "closed and read-only")
        self.assertNotContains(page, "Add note")

    def test_reopening_clears_the_resolution_but_keeps_history(self):
        self.post("status", {"status": "closed", "resolution": "Done"})
        resp = self.post("status", {"status": "in_progress"})
        self.assertContains(resp, "must be reopened")
        self.post("status", {"status": "open"})
        self.case.refresh_from_db()
        self.assertEqual((self.case.status, self.case.resolution, self.case.closed_at), ("open", "", None))
        self.assertTrue(self.case.events.filter(detail__contains="Reopened (previous resolution: Done)").exists())
        self.post("note", {"body": "works again"})
        self.assertEqual(self.case.notes.count(), 1)

    def test_assignment(self):
        self.post("assign", {"assignee": self.other.pk})
        self.case.refresh_from_db()
        self.assertEqual(self.case.assigned_to, self.other)
        resp = self.post("assign", {"assignee": self.reviewer.pk})
        self.assertContains(resp, "valid choice")
        self.post("assign", {"assignee": ""})
        self.case.refresh_from_db()
        self.assertIsNone(self.case.assigned_to)
        self.assertEqual(self.case.events.filter(kind=CaseEvent.Kind.ASSIGNED).count(), 2)

    def test_inactive_user_cannot_be_assigned(self):
        self.other.is_active = False
        self.other.save()
        with self.assertRaises(services.CaseError):
            services.assign(self.case, self.investigator, self.other)

    def test_details_update(self):
        self.post("details", {"title": "Renamed", "description": "New text", "priority": "4"})
        self.case.refresh_from_db()
        self.assertEqual((self.case.title, self.case.priority), ("Renamed", 4))
        event = self.case.events.filter(kind=CaseEvent.Kind.DETAILS).get()
        self.assertIn("title", event.detail)
        self.assertIn("priority Medium -> Critical", event.detail)
        self.assertContains(self.post("details", {"title": "Renamed", "description": "New text", "priority": "4"}), "No changes to save")

    def test_notes_are_logged_escaped_and_permanent(self):
        self.post("note", {"body": "<script>alert(1)</script>"})
        page = self.client.get(self.url("detail", self.case))
        self.assertNotContains(page, "<script>alert(1)</script>")
        self.assertContains(page, "&lt;script&gt;alert(1)&lt;/script&gt;")
        note = self.case.notes.get()
        with self.assertRaises(AuditImmutableError):
            note.delete()
        with self.assertRaises(AuditImmutableError):
            CaseNote.objects.all().update(body="x")
        self.assertContains(self.post("note", {"body": "  "}), "required")
        self.assertEqual(self.case.notes.count(), 1)

    def test_findings_and_status(self):
        self.post("finding_add", {"title": "Weak admin password", "severity": "3", "description": "Seen in log"})
        finding = self.case.case_findings.get()
        self.assertEqual((finding.severity, finding.status), (3, "open"))
        self.post("finding_update", {"status": "confirmed"}, finding.pk)
        finding.refresh_from_db()
        self.assertEqual(finding.status, "confirmed")
        self.assertTrue(self.case.events.filter(kind=CaseEvent.Kind.FINDING_UPDATED, detail__contains="open -> confirmed").exists())
        self.assertEqual(self.client.post(self.url("finding_update", self.case, 99999), {"status": "resolved"}).status_code, 404)
        other = self.new_case("Other case")
        self.assertEqual(self.client.post(self.url("finding_update", other, finding.pk), {"status": "resolved"}).status_code, 404)  # cannot touch another case's finding

    def test_remediation(self):
        self.post("finding_add", {"title": "Open telnet", "severity": "3"})
        finding = self.case.case_findings.get()
        yesterday = (timezone.now().date() - timedelta(days=1)).isoformat()
        self.post("remediation_add", {"title": "Disable telnet", "details": "Use SSH", "finding": finding.pk, "owner": self.other.pk, "due_date": yesterday})
        item = self.case.remediations.get()
        self.assertEqual((item.owner, item.finding, item.status, item.is_overdue), (self.other, finding, "todo", True))
        self.post("remediation_update", {"status": "done"}, item.pk)
        item.refresh_from_db()
        self.assertEqual((item.status, item.is_overdue), ("done", False))
        self.assertTrue(self.case.events.filter(kind=CaseEvent.Kind.REMEDIATION_UPDATED).exists())

    def test_remediation_validation(self):
        other = self.new_case("Other")
        foreign = services.add_finding(other, self.investigator, title="Elsewhere", severity=2, description="")
        resp = self.post("remediation_add", {"title": "x", "finding": foreign.pk})
        self.assertContains(resp, "valid choice")  # another case's finding is not offered
        resp = self.post("remediation_add", {"title": "x", "owner": self.reviewer.pk})
        self.assertContains(resp, "valid choice")
        resp = self.post("remediation_add", {"title": "x", "due_date": "not-a-date"})
        self.assertContains(resp, "valid date")
        self.assertEqual(self.case.remediations.count(), 0)

    def test_every_action_is_on_the_timeline_in_order(self):
        self.post("note", {"body": "n"})
        self.post("finding_add", {"title": "f", "severity": "1"})
        self.post("status", {"status": "in_review"})
        kinds = [e.kind for e in self.case.events.all()]
        self.assertEqual(kinds, ["created", "note_added", "finding_added", "status_changed"])
        page = self.client.get(self.url("detail", self.case))
        self.assertContains(page, "Finding recorded")
        events = list(page.context["events"])
        self.assertEqual(events, sorted(events, key=lambda e: (e.timestamp, e.pk)))

    def test_timeline_cannot_be_changed(self):
        event = self.case.events.first()
        event.detail = "x"
        with self.assertRaises(AuditImmutableError):
            event.save()
        with self.assertRaises(AuditImmutableError):
            event.delete()
        with self.assertRaises(AuditImmutableError):
            CaseEvent.objects.all().delete()

    def test_reviewers_cannot_change_anything(self):
        self.client.force_login(self.reviewer)
        for name, data in (("details", {"title": "x", "priority": "1"}), ("status", {"status": "closed", "resolution": "x"}), ("assign", {}),
                           ("note", {"body": "x"}), ("finding_add", {"title": "x", "severity": "1"}), ("remediation_add", {"title": "x"}),
                           ("link", {"item": 1})):
            args = ("scan",) if name == "link" else ()
            self.assertEqual(self.client.post(self.url(name, self.case, *args), data).status_code, 403, name)
        self.assertEqual(self.case.events.count(), 1)

    def test_post_actions_reject_get_and_anonymous(self):
        self.assertEqual(self.client.get(self.url("note", self.case)).status_code, 405)
        self.assertEqual(Client().post(self.url("note", self.case), {"body": "x"}).status_code, 302)


class LinkingTests(CaseTestCase):
    def setUp(self):
        super().setUp()
        self.case = self.new_case()

    def link(self, kind, obj):
        return self.client.post(self.url("link", self.case, kind), {"item": obj.pk}, follow=True)

    def test_link_and_unlink_each_kind(self):
        scan, evidence, imp = self.make_scan(), self.make_evidence(), self.make_import()
        for kind, obj in (("scan", scan), ("evidence", evidence), ("network", imp)):
            self.assertContains(self.link(kind, obj), "Item linked")
        self.assertEqual((self.case.scans.count(), self.case.evidence_items.count(), self.case.network_imports.count()), (1, 1, 1))
        self.assertEqual(self.case.events.filter(kind=CaseEvent.Kind.LINKED).count(), 3)
        self.assertTrue(AuditEvent.objects.filter(action=AuditAction.CASE_LINKED).exists())
        page = self.client.get(self.url("detail", self.case))
        self.assertContains(page, evidence.evidence_id)
        self.assertEqual(page.context["related"]["total"], 3)  # 2 scan findings + 1 network finding
        self.assertEqual(page.context["related"]["counts"]["High"], 2)
        self.client.post(self.url("unlink", self.case, "scan", scan.pk))
        self.client.post(self.url("unlink", self.case, "network", imp.pk))
        self.assertEqual((self.case.scans.count(), self.case.network_imports.count()), (0, 0))
        self.assertEqual(self.case.events.filter(kind=CaseEvent.Kind.UNLINKED).count(), 2)

    def test_linking_evidence_records_custody_and_does_not_change_it(self):
        evidence = self.make_evidence()
        before = (evidence.sha256, evidence.integrity_status, evidence.case_reference)
        self.link("evidence", evidence)
        self.client.post(self.url("unlink", self.case, "evidence", evidence.pk))
        evidence.refresh_from_db()
        self.assertEqual((evidence.sha256, evidence.integrity_status, evidence.case_reference), before)
        actions = [e.action for e in evidence.custody_events.all()]
        self.assertIn(CustodyAction.CASE_LINKED, actions)
        self.assertIn(CustodyAction.CASE_UNLINKED, actions)
        self.assertTrue(forensic_services.chain_status(evidence)[0])

    def test_duplicates_and_unknown_items_are_rejected(self):
        scan = self.make_scan()
        self.link("scan", scan)
        self.assertContains(self.link("scan", scan), "valid choice")  # already linked, so not offered
        with self.assertRaises(services.CaseError):
            services.link_item(self.case, self.investigator, "scan", scan)
        resp = self.client.post(self.url("link", self.case, "scan"), {"item": 99999}, follow=True)
        self.assertContains(resp, "valid choice")
        self.assertEqual(self.client.post(self.url("link", self.case, "bogus"), {"item": 1}).status_code, 404)
        self.assertEqual(self.client.post(self.url("unlink", self.case, "bogus", 1)).status_code, 404)
        self.assertContains(self.client.post(self.url("unlink", self.case, "scan", self.make_scan().pk), follow=True), "not linked")

    def test_failed_scans_are_not_offered(self):
        failed = Scan.objects.create(requested_by=self.investigator, requested_url="https://x.test/", host="x.test", status=Scan.Status.FAILED)
        self.assertContains(self.link("scan", failed), "valid choice")

    def test_linked_cases_appear_on_the_item_pages(self):
        scan, evidence, imp = self.make_scan(), self.make_evidence(), self.make_import()
        self.link("scan", scan), self.link("evidence", evidence), self.link("network", imp)
        for url in (reverse("scanner:scan_detail", args=[scan.pk]), reverse("forensics:item_detail", args=[evidence.pk]),
                    reverse("network_analysis:import_detail", args=[imp.pk])):
            self.assertContains(self.client.get(url), self.case.case_id)


class DashboardTests(CaseTestCase):
    def test_dashboard_shows_real_case_numbers(self):
        a = self.new_case("A", priority=4, assigned_to=self.investigator)
        self.new_case("B", priority=1)
        c = self.new_case("C")
        services.change_status(c, self.investigator, "closed", "Done")
        ctx = self.client.get(reverse("core:dashboard")).context
        self.assertEqual((ctx["cases_total"], ctx["cases_active"], ctx["cases_urgent"], ctx["cases_mine"]), (3, 2, 1, 1))
        self.assertContains(self.client.get(reverse("core:dashboard")), a.case_id)

    def test_empty_state(self):
        self.assertContains(self.client.get(reverse("core:dashboard")), "No cases yet")
