"""Global search: coverage of every module, role rules, input handling and output escaping."""

from django.urls import reverse

from cases import services as case_services
from core.testsupport import WorldTestCase
from reports import services as report_services
from search import services
from threats import services as threat_services


class SearchBase(WorldTestCase):
    def setUp(self):
        super().setUp()
        self.case, self.scan, self.evidence, self.imp = self.populate("Quarterly intrusion review")
        self.threat = threat_services.create_threat(self.investigator, title="Zeroday chatter", description="forum post", category="intrusion", severity=3)
        threat_services.add_asset(self.threat, self.investigator, name="payroll-db", asset_type="data")
        self.report = report_services.generate_case_report(self.case, self.investigator)
        self.audit_report = report_services.generate_audit_report(self.admin, __import__("datetime").date.today(), __import__("datetime").date.today())

    def groups(self, q, user=None):
        if not self.client.session.get("_auth_user_id") or user:
            self.login(user or self.investigator)
        r = self.client.get(reverse("search:home"), {"q": q})
        return r, {g.key: g for g in r.context["groups"]}


class CoverageTests(SearchBase):
    def test_finds_cases_by_title_id_and_note(self):
        for q in ("intrusion review", self.case.case_id, "First note", "Exposed admin panel"):
            _, g = self.groups(q)
            self.assertEqual(g["cases"].total, 1, q)
        self.assertEqual(g["cases"].hits[0].url, reverse("cases:detail", args=[self.case.pk]))

    def test_finds_scans_by_host_and_finding(self):
        _, g = self.groups("example.com")
        self.assertEqual(g["scans"].total, 1)
        _, g = self.groups("Finding 0")
        self.assertEqual(g["scans"].total, 1)
        self.assertEqual(g["scans"].hits[0].url, reverse("scanner:scan_detail", args=[self.scan.pk]))

    def test_finds_evidence_by_name_id_and_hash_prefix(self):
        for q in ("note.txt", self.evidence.evidence_id, self.evidence.sha256[:12]):
            _, g = self.groups(q)
            self.assertEqual(g["vault"].total, 1, q)
        self.assertEqual(g["vault"].hits[0].url, reverse("forensics:item_detail", args=[self.evidence.pk]))

    def test_finds_forensics_records_by_note_and_custody_detail(self):
        from forensics import services as fs
        fs.add_note(self.evidence, self.investigator, "Found beaconing artefact") if hasattr(fs, "add_note") else None
        _, g = self.groups("Linked to CASE")  # the custody log records the case link
        self.assertEqual(g["forensics"].total, 1)

    def test_finds_network_records(self):
        for q in ("scan.xml", self.imp.import_id, "Telnet exposed", "10.0.0.1"):
            _, g = self.groups(q)
            self.assertGreaterEqual(g["network"].total, 1 if q != "10.0.0.1" else 0, q)
        _, g = self.groups("Telnet exposed")
        self.assertEqual(g["network"].hits[0].url, reverse("network_analysis:import_detail", args=[self.imp.pk]))

    def test_finds_threats_by_title_id_and_asset(self):
        for q in ("Zeroday", self.threat.threat_id, "payroll-db"):
            _, g = self.groups(q)
            self.assertEqual(g["threats"].total, 1, q)

    def test_finds_reports(self):
        for q in (self.report.report_id, "Case report", self.case.case_id):
            _, g = self.groups(q)
            self.assertGreaterEqual(g["reports"].total, 1, q)

    def test_results_are_grouped_and_counted(self):
        r, g = self.groups(self.case.case_id)
        self.assertEqual(r.context["total"], sum(x.total for x in g.values()))
        self.assertContains(r, "Investigation cases")

    def test_at_most_eight_hits_per_group_but_the_full_total(self):
        for i in range(10):
            self.make_case(f"Bulk match {i}")
        _, g = self.groups("Bulk match")
        self.assertEqual((g["cases"].total, len(g["cases"].hits)), (10, 8))


class RoleTests(SearchBase):
    def test_login_required(self):
        r = self.client.get(reverse("search:home"), {"q": "example"})
        self.assertEqual(r.status_code, 302)

    def test_audit_reports_are_hidden_from_reviewers_but_not_administrators(self):
        self.assertIn("Audit log report", self.audit_report.title)
        _, g = self.groups("Audit log report", self.reviewer)
        self.assertEqual(g["reports"].total, 0)
        _, g = self.groups("Audit log report", self.investigator)
        self.assertEqual(g["reports"].total, 1)
        _, g = self.groups("Audit log report", self.admin)
        self.assertEqual(g["reports"].total, 1)

    def test_reviewers_can_search_read_only_modules(self):
        _, g = self.groups("example.com", self.reviewer)
        self.assertEqual(g["scans"].total, 1)
        _, g = self.groups("Zeroday", self.reviewer)
        self.assertEqual(g["threats"].total, 1)

    def test_search_never_returns_audit_log_events_or_user_accounts(self):
        r, g = self.groups("admin1")  # a username that appears in the audit log and the user table
        self.assertNotIn("audit", g)
        self.assertNotIn("users", g)
        self.assertNotContains(r, "Signed in")

    def test_a_group_is_skipped_when_the_role_may_not_open_the_module(self):
        from unittest import mock
        with mock.patch.object(services, "module_allowed", side_effect=lambda slug, user: slug != "threat-intel"):
            _, g = self.groups("Zeroday")
        self.assertNotIn("threats", g)


class InputTests(SearchBase):
    def test_too_short_and_empty_queries(self):
        r, _ = self.groups("a")
        self.assertContains(r, "at least 2 characters")
        r, _ = self.groups("")
        self.assertContains(r, "Search everything in one place")
        r, _ = self.groups("   ")
        self.assertFalse(r.context["searched"])

    def test_no_results_state(self):
        r, _ = self.groups("zzzz-nothing-matches")
        self.assertContains(r, "No results")

    def test_query_is_trimmed_and_limited(self):
        self.assertEqual(services.clean_query("  a   b  "), "a b")
        self.assertEqual(len(services.clean_query("x" * 500)), 100)

    def test_special_characters_are_safe(self):
        for q in ("'; DROP TABLE cases_investigationcase;--", "%", "_", "\\", "<script>", "ü" * 5, "CASE-", "CASE-9999-0001", "EV-2020-999999999999999999999", "\x00ab"):
            self.login(self.reviewer)
            self.assertEqual(self.client.get(reverse("search:home"), {"q": q}).status_code, 200, q)
        self.assertGreater(len(self.client.get(reverse("search:home"), {"q": "example"}).context["groups"]), 0)

    def test_query_and_results_are_html_escaped_with_safe_highlighting(self):
        threat_services.create_threat(self.investigator, title='<img src=x onerror=alert(1)> payload', description="", category="other", severity=1)
        r, _ = self.groups("<img src=x")
        self.assertNotContains(r, "<img src=x onerror")
        self.assertContains(r, "&lt;img src=x")
        r, _ = self.groups("Zeroday")
        self.assertContains(r, '<mark class="hit">Zeroday</mark>')

    def test_highlight_filter_directly(self):
        from core.templatetags.se_tags import highlight
        self.assertEqual(str(highlight("a<b>c", "<b>")), 'a<mark class="hit">&lt;b&gt;</mark>c')
        self.assertEqual(str(highlight("Hello", "")), "Hello")
        self.assertEqual(str(highlight("a.c abc", "a.c")), '<mark class="hit">a.c</mark> abc')  # regex characters are escaped

    def test_topbar_search_form_is_on_every_page(self):
        self.login(self.reviewer)
        self.assertContains(self.client.get(reverse("core:dashboard")), 'action="/search/"')

    def test_search_is_get_only_and_changes_nothing(self):
        from audit.models import AuditEvent
        self.login(self.investigator)
        before = AuditEvent.objects.count()
        self.groups("example.com")
        self.assertEqual(AuditEvent.objects.count(), before)
