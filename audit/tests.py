"""Tests for the append-only audit log."""

from django.test import RequestFactory, TestCase
from django.urls import reverse

from accounts.models import Role, User
from audit import services
from audit.models import AuditAction, AuditEvent, AuditImmutableError

PASSWORD = "Str0ng-Pass-Phrase!42"


class AuditServiceTests(TestCase):
    def test_record_stores_ip_and_user_agent(self):
        request = RequestFactory().get("/", REMOTE_ADDR="203.0.113.9", HTTP_USER_AGENT="unit-test")
        event = services.record(AuditAction.LOGIN, request=request, actor_label="bob")
        self.assertEqual(event.ip_address, "203.0.113.9")
        self.assertEqual(event.user_agent, "unit-test")
        self.assertEqual(event.actor_label, "bob")

    def test_invalid_remote_addr_is_stored_as_null(self):
        request = RequestFactory().get("/", REMOTE_ADDR="not-an-ip")
        event = services.record(AuditAction.LOGIN, request=request, actor_label="bob")
        self.assertIsNone(event.ip_address)

    def test_forged_forwarded_header_is_ignored(self):
        request = RequestFactory().get("/", REMOTE_ADDR="203.0.113.9", HTTP_X_FORWARDED_FOR="10.0.0.1")
        self.assertEqual(services.client_ip(request), "203.0.113.9")

    def test_long_values_are_truncated(self):
        event = services.record(AuditAction.LOGIN_FAILED, actor_label="x" * 500, detail="d" * 5000)
        self.assertEqual(len(event.actor_label), 150)
        self.assertEqual(len(event.detail), 1000)


class AppendOnlyTests(TestCase):
    def setUp(self):
        self.event = services.record(AuditAction.LOGIN, actor_label="bob")

    def test_existing_event_cannot_be_modified(self):
        self.event.target = "tampered"
        with self.assertRaises(AuditImmutableError):
            self.event.save()

    def test_event_cannot_be_deleted(self):
        with self.assertRaises(AuditImmutableError):
            self.event.delete()

    def test_queryset_update_and_delete_are_blocked(self):
        with self.assertRaises(AuditImmutableError):
            AuditEvent.objects.all().update(target="tampered")
        with self.assertRaises(AuditImmutableError):
            AuditEvent.objects.all().delete()
        self.assertTrue(AuditEvent.objects.filter(pk=self.event.pk).exists())

    def test_removing_a_user_keeps_the_audit_trail(self):
        user = User.objects.create_user("temp", password=PASSWORD)
        event = services.record(AuditAction.LOGIN, actor=user)
        user.delete()
        event.refresh_from_db()
        self.assertIsNone(event.actor)
        self.assertEqual(event.actor_label, "temp")


class AuditViewTests(TestCase):
    def setUp(self):
        services.record(AuditAction.LOGIN_FAILED, actor_label="mallory")
        services.record(AuditAction.USER_CREATED, actor_label="admin1", target="newuser")

    def login(self, role):
        user = User.objects.create_user(f"u_{role}", password=PASSWORD, role=role)
        self.client.force_login(user)

    def test_reviewer_is_forbidden(self):
        self.login(Role.REVIEWER)
        self.assertEqual(self.client.get(reverse("audit:list")).status_code, 403)

    def test_anonymous_is_redirected(self):
        self.assertEqual(self.client.get(reverse("audit:list")).status_code, 302)

    def test_investigator_and_admin_can_view(self):
        for role in (Role.INVESTIGATOR, Role.ADMIN):
            self.login(role)
            self.assertEqual(self.client.get(reverse("audit:list")).status_code, 200)

    def test_filter_by_action(self):
        self.login(Role.ADMIN)
        response = self.client.get(reverse("audit:list"), {"action": AuditAction.LOGIN_FAILED})
        actions = {e.action for e in response.context["events"]}
        self.assertEqual(actions, {AuditAction.LOGIN_FAILED})

    def test_search_by_user(self):
        self.login(Role.ADMIN)
        response = self.client.get(reverse("audit:list"), {"q": "mallory"})
        self.assertTrue(all("mallory" in e.actor_label for e in response.context["events"]))

    def test_invalid_filter_value_is_ignored(self):
        self.login(Role.ADMIN)
        response = self.client.get(reverse("audit:list"), {"action": "'; DROP TABLE x;--"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["selected_action"], "")

    def test_output_is_escaped(self):
        services.record(AuditAction.LOGIN_FAILED, actor_label="<script>alert(1)</script>")
        self.login(Role.ADMIN)
        response = self.client.get(reverse("audit:list"))
        self.assertNotContains(response, "<script>alert(1)</script>")
        self.assertContains(response, "&lt;script&gt;alert(1)&lt;/script&gt;")
