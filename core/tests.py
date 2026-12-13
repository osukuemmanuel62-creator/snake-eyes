"""Unit/integration tests for the core app (dashboard, navigation, settings, module catalog)."""

from django.test import TestCase
from django.urls import reverse

from accounts.models import Role, User
from core.models import Module
from core.seed import CATALOG, ensure_modules

PASSWORD = "Str0ng-Pass-Phrase!42"


def make_user(username, role):
    return User.objects.create_user(username=username, password=PASSWORD, role=role)


class ModuleCatalogTests(TestCase):
    def test_catalog_is_seeded_after_migrate(self):
        self.assertEqual(Module.objects.count(), len(CATALOG))

    def test_seeding_is_idempotent(self):
        ensure_modules()
        ensure_modules()
        self.assertEqual(Module.objects.count(), len(CATALOG))

    def test_only_released_phase_modules_are_live(self):
        live = {m.slug for m in Module.objects.all() if m.is_live}
        self.assertEqual(live, {"audit", "scanner", "scan-history", "forensics", "evidence-vault", "network", "cases", "reports",
                         "threat-intel", "case-timeline", "notifications", "search", "activity", "backups"})


class DashboardTests(TestCase):
    def test_anonymous_user_is_redirected_to_login(self):
        response = self.client.get(reverse("core:dashboard"))
        self.assertRedirects(response, f"{reverse('accounts:login')}?next=/")

    def test_dashboard_renders_database_modules(self):
        self.client.force_login(make_user("alice", Role.INVESTIGATOR))
        response = self.client.get(reverse("core:dashboard"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Module overview")
        self.assertContains(response, "Vulnerability Scanner")
        self.assertNotContains(response, "Not built yet")  # every module is released in phase 6

    def test_dashboard_shows_real_audit_events_to_investigators(self):
        self.client.force_login(make_user("alice", Role.INVESTIGATOR))  # login writes an audit event
        response = self.client.get(reverse("core:dashboard"))
        self.assertContains(response, "Signed in")
        self.assertGreaterEqual(response.context["events_24h"], 1)

    def test_reviewer_does_not_see_audit_events(self):
        self.client.force_login(make_user("rita", Role.REVIEWER))
        response = self.client.get(reverse("core:dashboard"))
        self.assertContains(response, "visible to administrators and investigators")
        self.assertNotIn("recent_events", response.context)

    def test_dashboard_has_no_fabricated_security_data(self):
        self.client.force_login(make_user("alice", Role.ADMIN))
        response = self.client.get(reverse("core:dashboard"))
        self.assertContains(response, "No scans yet")


class NavigationTests(TestCase):
    def test_every_module_is_a_link_once_released(self):
        self.client.force_login(make_user("alice", Role.ADMIN))
        response = self.client.get(reverse("core:dashboard"))
        self.assertNotContains(response, 'aria-disabled="true"')
        for name in ("cases:list", "reports:home", "network_analysis:home", "forensics:vault", "scanner:history"):
            self.assertContains(response, f'href="{reverse(name)}"')

    def test_forensics_links_are_live(self):
        self.client.force_login(make_user("alice", Role.REVIEWER))
        response = self.client.get(reverse("core:dashboard"))
        self.assertContains(response, f'href="{reverse("forensics:upload")}"')
        self.assertContains(response, f'href="{reverse("forensics:vault")}"')

    def test_network_link_is_live(self):
        self.client.force_login(make_user("alice", Role.REVIEWER))
        response = self.client.get(reverse("core:dashboard"))
        self.assertContains(response, f'href="{reverse("network_analysis:home")}"')

    def test_scanner_links_are_live(self):
        self.client.force_login(make_user("alice", Role.REVIEWER))
        response = self.client.get(reverse("core:dashboard"))
        self.assertContains(response, f'href="{reverse("scanner:scan_new")}"')

    def test_admin_sees_admin_links(self):
        self.client.force_login(make_user("alice", Role.ADMIN))
        response = self.client.get(reverse("core:dashboard"))
        self.assertContains(response, reverse("accounts:user_list"))
        self.assertContains(response, reverse("core:settings"))
        self.assertContains(response, reverse("audit:list"))

    def test_reviewer_does_not_see_restricted_links(self):
        self.client.force_login(make_user("rita", Role.REVIEWER))
        response = self.client.get(reverse("core:dashboard"))
        self.assertNotContains(response, f'href="{reverse("accounts:user_list")}"')
        self.assertNotContains(response, f'href="{reverse("core:settings")}"')
        self.assertNotContains(response, f'href="{reverse("audit:list")}"')


class SettingsPageTests(TestCase):
    def test_settings_requires_admin(self):
        self.client.force_login(make_user("ivan", Role.INVESTIGATOR))
        self.assertEqual(self.client.get(reverse("core:settings")).status_code, 403)

    def test_admin_can_view_settings(self):
        self.client.force_login(make_user("alice", Role.ADMIN))
        response = self.client.get(reverse("core:settings"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Security configuration")

    def test_anonymous_is_redirected(self):
        response = self.client.get(reverse("core:settings"))
        self.assertEqual(response.status_code, 302)


class ErrorPageTests(TestCase):
    def test_unknown_url_returns_404(self):
        self.client.force_login(make_user("alice", Role.ADMIN))
        self.assertEqual(self.client.get("/definitely-not-a-page/").status_code, 404)
