"""System Activity monitoring and the Phase 6 audit actions."""

from datetime import timedelta

from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from accounts.models import Role
from audit import activity, services
from audit.models import AuditAction, AuditEvent
from core.testsupport import PASSWORD, WorldTestCase, make_user


class ActivityModuleTests(TestCase):
    def test_categories(self):
        expected = {"auth.login": "auth", "auth.login_failed": "auth", "user.created": "admin", "target.updated": "admin", "backup.created": "admin",
                    "case.updated": "case", "report.generated": "report", "evidence.uploaded": "evidence", "threat.created": "threat", "scan.run": "scan",
                    "network.imported": "network", "something.new": "other"}
        for action, category in expected.items():
            self.assertEqual(activity.category_of(action), category, action)

    def test_every_existing_action_has_a_category(self):
        for value in AuditAction.values:
            self.assertNotEqual(activity.category_of(value), "other", value)

    def test_phase6_actions_fit_the_column_and_have_labels(self):
        for value in activity.LABELS:
            self.assertLessEqual(len(value), 40)
        self.assertEqual(activity.label_for("backup.created"), "Database backup created")
        self.assertEqual(activity.label_for("auth.login", dict(AuditAction.choices)), "Signed in")
        self.assertEqual(activity.label_for("unknown.thing"), "unknown.thing")

    def test_events_with_new_actions_display_and_tone(self):
        e = services.record("backup.rejected", actor_label="x", detail="bad")
        self.assertEqual((e.get_action_display(), e.tone, e.category), ("Backup file rejected", "danger", "admin"))
        self.assertEqual(services.record("threat.created", actor_label="x").tone, "info")
        self.assertEqual(services.record("login.weird", actor_label="x").tone, "muted")


class ActivityViewTests(WorldTestCase):
    def setUp(self):
        super().setUp()
        services.record("auth.login", actor=self.admin)
        services.record("auth.login_failed", actor_label="mallory", detail="bad password")
        services.record("user.created", actor=self.admin, target="newbie")
        services.record("case.created", actor=self.investigator, target="CASE-1")
        services.record("report.generated", actor=self.investigator, target="RP-1")
        services.record("evidence.uploaded", actor=self.investigator, target="EV-1")
        services.record("backup.created", actor=self.admin, target="BK-1")

    def test_only_administrators_can_view(self):
        url = reverse("audit:activity")
        for user in (self.investigator, self.reviewer):
            self.login(user)
            self.assertEqual(self.client.get(url).status_code, 403, user.role)
        self.client.logout()
        self.assertEqual(self.client.get(url).status_code, 302)
        self.login(self.admin)
        self.assertEqual(self.client.get(url).status_code, 200)

    def test_counts_are_computed_from_the_log(self):
        self.login(self.admin)
        r = self.client.get(reverse("audit:activity"))
        c = r.context
        self.assertEqual((c["logins"], c["failed"]), (2, 1))  # the admin login above plus force_login's signal
        self.assertEqual((c["by_category"]["admin"], c["by_category"]["case"], c["by_category"]["report"], c["by_category"]["evidence"]), (2, 1, 1, 1))
        self.assertContains(r, "Database backup created")

    def test_category_and_user_filters(self):
        self.login(self.admin)
        url = reverse("audit:activity")
        rows = lambda **p: {e.action for e in self.client.get(url, p).context["events"]}  # noqa: E731
        self.assertEqual(rows(category="case"), {"case.created"})
        self.assertEqual(rows(category="admin"), {"user.created", "backup.created"})
        self.assertEqual(rows(user="mallory"), {"auth.login_failed"})
        self.assertEqual(rows(q="newbie"), {"user.created"})
        self.assertEqual(rows(category="bogus"), rows())  # unknown filter values are ignored

    def test_time_window_is_respected(self):
        old = services.record("case.updated", actor=self.investigator, target="OLD")
        AuditEvent.objects.filter(pk=old.pk)  # append-only: rewrite the timestamp with a raw update on the table
        from django.db import connection
        with connection.cursor() as cur:
            cur.execute("UPDATE audit_auditevent SET timestamp = %s WHERE id = %s", [timezone.now() - timedelta(days=40), old.pk])
        self.login(self.admin)
        targets = lambda days: {e.target for e in self.client.get(reverse("audit:activity"), {"days": days}).context["events"]}  # noqa: E731
        self.assertNotIn("OLD", targets(30))
        self.assertIn("OLD", targets(90))
        self.assertEqual(self.client.get(reverse("audit:activity"), {"days": "zzz"}).context["days"], 7)  # falls back safely

    def test_24h_window_has_no_daily_chart_and_says_so(self):
        self.login(self.admin)
        r = self.client.get(reverse("audit:activity"), {"days": 1})
        self.assertContains(r, "Daily chart needs 7 days or more")

    def test_empty_period(self):
        AuditEvent.objects.all()  # nothing to delete (append-only); just filter to something with no events
        self.login(self.admin)
        r = self.client.get(reverse("audit:activity"), {"q": "zzz-nothing"})
        self.assertContains(r, "No events match")

    def test_events_are_escaped(self):
        services.record("case.updated", actor_label="x", detail="<script>alert(1)</script>")
        self.login(self.admin)
        r = self.client.get(reverse("audit:activity"), {"category": "case"})
        self.assertNotContains(r, "<script>alert(1)</script>")


class ExistingAuditListTests(WorldTestCase):
    def test_investigators_do_not_see_backup_events_but_admins_do(self):
        services.record("backup.created", actor=self.admin, target="BK-1")
        services.record("case.created", actor=self.admin, target="CASE-1")
        self.login(self.investigator)
        actions = {e.action for e in self.client.get(reverse("audit:list")).context["events"]}
        self.assertIn("case.created", actions)
        self.assertNotIn("backup.created", actions)
        filtered = {e.action for e in self.client.get(reverse("audit:list"), {"action": "backup.created"}).context["events"]}
        self.assertNotIn("backup.created", filtered)  # asking for it explicitly does not reveal it either
        self.login(self.admin)
        self.assertIn("backup.created", {e.action for e in self.client.get(reverse("audit:list")).context["events"]})
        self.assertEqual({e.action for e in self.client.get(reverse("audit:list"), {"action": "backup.created"}).context["events"]}, {"backup.created"})

    def test_login_and_logout_are_recorded(self):
        user = make_user("zed", Role.INVESTIGATOR)
        self.client.post(reverse("accounts:login"), {"username": "zed", "password": PASSWORD})
        self.client.post(reverse("accounts:logout"))
        got = set(AuditEvent.objects.filter(actor_label="zed").values_list("action", flat=True))
        self.assertTrue({"auth.login", "auth.logout"} <= got)
