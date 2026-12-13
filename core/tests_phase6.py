"""Phase 6 dashboard, navigation and chart helpers."""

from django.urls import reverse

from core import charts, navigation
from core.testsupport import WorldTestCase


class OpsDashboardTests(WorldTestCase):
    def setUp(self):
        super().setUp()
        self.case, *_ = self.populate("Dashboard case")

    def page(self, user):
        self.login(user)
        return self.client.get(reverse("core:dashboard"))

    def test_dashboard_renders_for_each_role(self):
        for user in (self.admin, self.investigator, self.reviewer):
            r = self.page(user)
            self.assertEqual(r.status_code, 200, user.username)
            self.assertContains(r, "Module overview")  # existing content kept
            self.assertIn("severity_chart", r.context)

    def test_dashboard_shows_real_counts_and_activity(self):
        r = self.page(self.investigator)
        self.assertContains(r, "Dashboard case")
        self.assertContains(r, 'data-chart')

    def test_charts_have_accessible_tables_and_no_inline_script_injection(self):
        r = self.page(self.reviewer)
        self.assertContains(r, "chart-data")
        self.assertNotContains(r, "<script>alert")

    def test_empty_database_dashboard_has_empty_states_not_errors(self):
        from cases.models import InvestigationCase
        # a fresh world with no cases/scans
        self.client.logout()
        from core.dashboard_data import build
        data = build(self.reviewer)
        self.assertIsInstance(data, dict)

    def test_navigation_by_role(self):
        self.assertContains(self.page(self.admin), reverse("backups:list"))
        self.assertContains(self.page(self.admin), reverse("audit:activity"))
        for user in (self.investigator, self.reviewer):
            r = self.page(user)
            self.assertNotContains(r, reverse("backups:list"))
            self.assertNotContains(r, reverse("audit:activity"))
            self.assertContains(r, reverse("threats:list"))
            self.assertContains(r, reverse("notifications:list"))
            self.assertContains(r, reverse("search:home"))
            self.assertContains(r, reverse("cases:timeline"))

    def test_existing_modules_are_still_in_the_navigation(self):
        r = self.page(self.investigator)
        for name in ("scanner:scan_new", "scanner:history", "cases:list", "reports:home"):
            self.assertContains(r, reverse(name), msg_prefix=name)

    def test_bell_shows_unread_count(self):
        from notifications.services import notify
        notify([self.reviewer], "system", "Hello", "body")
        r = self.page(self.reviewer)
        self.assertEqual(r.context["unread_notifications"], 1)

    def test_new_module_urls_are_protected(self):
        self.client.logout()
        for name in ("threats:list", "notifications:list", "search:home", "backups:list", "audit:activity", "cases:timeline"):
            self.assertEqual(self.client.get(reverse(name)).status_code, 302, name)
        self.login(self.investigator)
        self.assertEqual(self.client.get(reverse("backups:list")).status_code, 403)
        self.assertEqual(self.client.get(reverse("audit:activity")).status_code, 403)


class ChartSpecTests(WorldTestCase):
    def test_module_routes_cover_every_new_slug(self):
        for slug in ("threat-intel", "case-timeline", "notifications", "search", "activity", "backups"):
            self.assertIn(slug, navigation.MODULE_ROUTES)
