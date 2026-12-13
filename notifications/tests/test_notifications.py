"""Notification creation rules, hooks from case/report workflows, and the notification views."""

from django.test import TestCase
from django.urls import reverse

from accounts.models import Role
from cases import services as case_services
from core.testsupport import WorldTestCase, make_user
from notifications import hooks, services
from notifications.models import Notification
from reports import services as report_services


class NotifyServiceTests(WorldTestCase):
    def test_creates_one_per_distinct_active_recipient_and_skips_actor(self):
        n = services.notify([self.investigator, self.investigator, self.other, None, self.admin], "case_updated", "Hello", actor=self.admin)
        self.assertEqual(n, 2)
        self.assertEqual(set(Notification.objects.values_list("recipient__username", flat=True)), {"inv1", "inv2"})

    def test_inactive_users_are_skipped(self):
        self.other.is_active = False
        self.other.save()
        self.assertEqual(services.notify([self.other], "case_updated", "x"), 0)

    def test_fields_are_truncated_to_column_sizes(self):
        services.notify([self.other], "case_updated", "T" * 500, "M" * 900)
        n = Notification.objects.get()
        self.assertEqual((len(n.title), len(n.message)), (200, 500))

    def test_only_internal_paths_are_kept(self):
        for bad in ("https://evil.example/", "//evil.example", "javascript:alert(1)", "/ok\r\nSet-Cookie: x=1", "\\\\evil", "relative/path", ""):
            self.assertEqual(services.safe_internal_path(bad), "", bad)
        self.assertEqual(services.safe_internal_path("/cases/3/"), "/cases/3/")
        services.notify([self.other], "case_updated", "x", url="https://evil.example/")
        self.assertEqual(Notification.objects.get().url, "")

    def test_a_database_error_never_propagates(self):
        from unittest import mock
        with mock.patch.object(Notification.objects, "bulk_create", side_effect=RuntimeError("db down")):
            self.assertEqual(services.notify([self.other], "case_updated", "x"), 0)

    def test_unread_count_and_mark_read(self):
        services.notify([self.other], "case_updated", "a")
        services.notify([self.other], "case_updated", "b")
        self.assertEqual(services.unread_count(self.other), 2)
        first = Notification.objects.filter(recipient=self.other).last()
        self.assertTrue(services.mark_read(self.other, first.pk))
        self.assertFalse(services.mark_read(self.other, first.pk))  # already read
        self.assertEqual(services.unread_count(self.other), 1)
        self.assertEqual(services.mark_all_read(self.other), 1)
        self.assertEqual(services.unread_count(self.other), 0)

    def test_cannot_mark_someone_elses_notification(self):
        services.notify([self.other], "case_updated", "a")
        n = Notification.objects.get()
        self.assertFalse(services.mark_read(self.investigator, n.pk))
        n.refresh_from_db()
        self.assertIsNone(n.read_at)

    def test_anonymous_count_is_zero(self):
        from django.contrib.auth.models import AnonymousUser
        self.assertEqual(services.unread_count(AnonymousUser()), 0)


class CaseHookTests(WorldTestCase):
    def kinds_for(self, user):
        return list(Notification.objects.filter(recipient=user).order_by("id").values_list("kind", flat=True))

    def test_assigning_a_case_notifies_the_assignee_only(self):
        case = self.make_case(user=self.admin)
        case_services.assign(case, self.admin, self.other)
        self.assertEqual(self.kinds_for(self.other), ["case_assigned"])
        self.assertEqual(self.kinds_for(self.admin), [])  # the actor is not told about their own action
        self.assertIn(case.case_id, Notification.objects.get().message)
        self.assertEqual(Notification.objects.get().url, reverse("cases:detail", args=[case.pk]))

    def test_creating_an_assigned_case_notifies_the_assignee(self):
        self.make_case(user=self.admin, assigned_to=self.other)
        self.assertEqual(self.kinds_for(self.other), ["case_assigned"])

    def test_self_assignment_creates_no_notification(self):
        case = self.make_case(user=self.investigator)
        case_services.assign(case, self.investigator, self.investigator)
        self.assertEqual(Notification.objects.count(), 0)

    def test_updating_a_case_notifies_assignee_and_creator(self):
        case = self.make_case(user=self.admin, assigned_to=self.other)
        Notification.objects.all().delete()
        case_services.add_note(case, self.investigator, "New observation")
        self.assertEqual(self.kinds_for(self.other), ["case_updated"])
        self.assertEqual(self.kinds_for(self.admin), ["case_updated"])  # creator
        self.assertEqual(self.kinds_for(self.investigator), [])

    def test_new_evidence_notification(self):
        case = self.make_case(user=self.admin, assigned_to=self.other)
        Notification.objects.all().delete()
        ev = self.make_evidence()
        case_services.link_item(case, self.investigator, "evidence", ev)
        self.assertEqual(self.kinds_for(self.other), ["evidence_attached"])  # and not also a generic "updated"
        self.assertIn(ev.evidence_id, Notification.objects.get(recipient=self.other).message)

    def test_linking_a_scan_is_a_normal_update(self):
        case = self.make_case(user=self.admin, assigned_to=self.other)
        Notification.objects.all().delete()
        case_services.link_item(case, self.investigator, "scan", self.make_scan())
        self.assertEqual(self.kinds_for(self.other), ["case_updated"])

    def test_closing_a_case_is_important_and_reaches_administrators(self):
        case = self.make_case(user=self.investigator, assigned_to=self.other)
        Notification.objects.all().delete()
        case_services.change_status(case, self.investigator, "closed", "Resolved.")
        self.assertEqual(self.kinds_for(self.other), ["important"])
        self.assertEqual(self.kinds_for(self.admin), ["important"])
        self.assertEqual(Notification.objects.get(recipient=self.admin).level, "warning")

    def test_critical_priority_is_a_critical_event(self):
        case = self.make_case(user=self.investigator, assigned_to=self.other)
        Notification.objects.all().delete()
        case_services.update_details(case, self.investigator, title=case.title, description=case.description, priority=4)
        n = Notification.objects.get(recipient=self.other)
        self.assertEqual((n.kind, n.level), ("important", "critical"))

    def test_high_severity_finding_is_important_low_is_not(self):
        case = self.make_case(user=self.investigator, assigned_to=self.other)
        Notification.objects.all().delete()
        case_services.add_finding(case, self.investigator, title="Low thing", severity=1, description="")
        self.assertEqual(self.kinds_for(self.other), ["case_updated"])
        case_services.add_finding(case, self.investigator, title="Big thing", severity=4, description="")
        self.assertEqual(self.kinds_for(self.other), ["case_updated", "important"])

    def test_case_report_notifies_case_people_and_the_generator(self):
        case = self.make_case(user=self.admin, assigned_to=self.other)
        Notification.objects.all().delete()
        report = report_services.generate_case_report(case, self.investigator)
        self.assertIn("report_generated", self.kinds_for(self.other))
        mine = Notification.objects.get(recipient=self.investigator)
        self.assertEqual((mine.kind, mine.url), ("report_generated", reverse("reports:view", args=[report.pk])))
        self.assertIn(report.report_id, mine.title)

    def test_posture_report_notifies_the_generator(self):
        report_services.generate_posture_report(self.investigator)
        self.assertEqual(self.kinds_for(self.investigator), ["report_generated"])

    def test_a_failing_hook_does_not_break_the_case_action(self):
        from unittest import mock
        case = self.make_case(user=self.admin, assigned_to=self.other)
        with mock.patch.object(hooks, "notify", side_effect=RuntimeError("boom")):
            case_services.add_note(case, self.investigator, "still saved")
        self.assertEqual(case.notes.count(), 1)

    def test_notifications_roll_back_with_a_failed_case_change(self):
        case = self.make_case(user=self.investigator, assigned_to=self.other)
        Notification.objects.all().delete()
        with self.assertRaises(case_services.CaseError):
            case_services.change_status(case, self.investigator, "closed", "")  # a resolution is required
        self.assertEqual(Notification.objects.count(), 0)


class NotificationViewTests(WorldTestCase):
    def setUp(self):
        super().setUp()
        services.notify([self.investigator], "case_updated", "First", "msg one", url="/cases/1/", actor=self.admin)
        services.notify([self.investigator], "important", "Second", level="critical", actor=self.admin)
        services.notify([self.other], "case_updated", "Not yours", actor=self.admin)

    def test_login_is_required(self):
        r = self.client.get(reverse("notifications:list"))
        self.assertEqual(r.status_code, 302)
        self.assertIn("/accounts/login/", r["Location"])

    def test_list_shows_only_my_notifications_and_the_unread_count(self):
        self.login(self.investigator)
        r = self.client.get(reverse("notifications:list"))
        self.assertContains(r, "First")
        self.assertContains(r, "Second")
        self.assertNotContains(r, "Not yours")
        self.assertEqual(r.context["unread"], 2)

    def test_bell_shows_unread_count_on_any_page(self):
        self.login(self.investigator)
        r = self.client.get(reverse("core:dashboard"))
        self.assertContains(r, "2 unread")
        self.assertEqual(r.context["unread_notifications"], 2)

    def test_open_marks_read_and_redirects_to_the_target(self):
        self.login(self.investigator)
        n = Notification.objects.get(title="First")
        r = self.client.get(reverse("notifications:open", args=[n.pk]))
        self.assertRedirects(r, "/cases/1/", fetch_redirect_response=False)
        n.refresh_from_db()
        self.assertTrue(n.is_read)

    def test_open_without_a_target_returns_to_the_list(self):
        self.login(self.investigator)
        n = Notification.objects.get(title="Second")
        self.assertRedirects(self.client.get(reverse("notifications:open", args=[n.pk])), reverse("notifications:list"))

    def test_cannot_open_or_mark_another_users_notification(self):
        self.login(self.investigator)
        other = Notification.objects.get(title="Not yours")
        self.assertEqual(self.client.get(reverse("notifications:open", args=[other.pk])).status_code, 404)
        self.assertEqual(self.client.post(reverse("notifications:read", args=[other.pk])).status_code, 404)
        other.refresh_from_db()
        self.assertFalse(other.is_read)

    def test_mark_read_and_mark_all_require_post(self):
        self.login(self.investigator)
        n = Notification.objects.get(title="First")
        self.assertEqual(self.client.get(reverse("notifications:read", args=[n.pk])).status_code, 405)
        self.assertEqual(self.client.get(reverse("notifications:read_all")).status_code, 405)

    def test_mark_single_and_all(self):
        self.login(self.investigator)
        n = Notification.objects.get(title="First")
        self.client.post(reverse("notifications:read", args=[n.pk]))
        self.assertEqual(services.unread_count(self.investigator), 1)
        r = self.client.post(reverse("notifications:read_all"), follow=True)
        self.assertContains(r, "marked as read")
        self.assertEqual(services.unread_count(self.investigator), 0)
        self.assertEqual(services.unread_count(self.other), 1)  # untouched

    def test_filters(self):
        self.login(self.investigator)
        Notification.objects.get(title="First").delete()
        r = self.client.get(reverse("notifications:list"), {"show": "unread", "kind": "important"})
        self.assertEqual(len(r.context["notifications"]), 1)
        r = self.client.get(reverse("notifications:list"), {"kind": "not-a-kind", "show": "bogus"})
        self.assertEqual(r.status_code, 200)

    def test_empty_state(self):
        self.login(self.reviewer)
        self.assertContains(self.client.get(reverse("notifications:list")), "No notifications yet")

    def test_reviewers_can_use_their_own_notifications(self):
        services.notify([self.reviewer], "important", "Heads up", actor=self.admin)
        self.login(self.reviewer)
        self.assertContains(self.client.get(reverse("notifications:list")), "Heads up")

    def test_messages_are_escaped(self):
        services.notify([self.reviewer], "important", "<script>alert(1)</script>", "<img src=x onerror=alert(1)>")
        self.login(self.reviewer)
        r = self.client.get(reverse("notifications:list"))
        self.assertNotContains(r, "<script>alert(1)</script>")
        self.assertNotContains(r, "<img src=x")
        self.assertContains(r, "&lt;script&gt;")
