"""Tests for authentication, roles, throttling and user management."""

from django.core.cache import cache
from django.test import Client, TestCase
from django.urls import reverse

from accounts import throttle
from accounts.models import Role, User
from audit.models import AuditAction, AuditEvent

PASSWORD = "Str0ng-Pass-Phrase!42"


def make_user(username, role=Role.REVIEWER, **extra):
    return User.objects.create_user(username=username, password=PASSWORD, role=role, **extra)


class RoleModelTests(TestCase):
    def test_default_role_is_least_privileged(self):
        self.assertEqual(User.objects.create_user("newbie", password=PASSWORD).role, Role.REVIEWER)

    def test_superuser_is_always_admin(self):
        root = User.objects.create_superuser("root", "root@example.org", PASSWORD)
        self.assertEqual(root.role, Role.ADMIN)

    def test_permission_helpers(self):
        self.assertTrue(make_user("a", Role.ADMIN).can_write)
        self.assertTrue(make_user("i", Role.INVESTIGATOR).can_write)
        self.assertFalse(make_user("r", Role.REVIEWER).can_write)
        self.assertFalse(make_user("r2", Role.REVIEWER).can_view_audit)


class LoginTests(TestCase):
    def setUp(self):
        cache.clear()
        self.user = make_user("alice", Role.INVESTIGATOR)

    def test_login_page_loads(self):
        response = self.client.get(reverse("accounts:login"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Sign in")

    def test_successful_login_redirects_and_is_audited(self):
        response = self.client.post(reverse("accounts:login"), {"username": "alice", "password": PASSWORD})
        self.assertRedirects(response, reverse("core:dashboard"))
        self.assertTrue(AuditEvent.objects.filter(action=AuditAction.LOGIN, actor_label="alice").exists())

    def test_wrong_password_is_rejected_and_audited(self):
        response = self.client.post(reverse("accounts:login"), {"username": "alice", "password": "nope"})
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Incorrect username or password")
        self.assertTrue(AuditEvent.objects.filter(action=AuditAction.LOGIN_FAILED, actor_label="alice").exists())

    def test_unknown_user_gets_same_message(self):
        response = self.client.post(reverse("accounts:login"), {"username": "ghost", "password": "nope"})
        self.assertContains(response, "Incorrect username or password")

    def test_password_is_never_stored_in_audit_log(self):
        self.client.post(reverse("accounts:login"), {"username": "alice", "password": "SuperSecretGuess1"})
        for event in AuditEvent.objects.all():
            self.assertNotIn("SuperSecretGuess1", f"{event.actor_label}{event.target}{event.detail}")

    def test_account_is_locked_after_repeated_failures(self):
        url = reverse("accounts:login")
        for _ in range(throttle.MAX_ATTEMPTS_PER_ACCOUNT):
            self.client.post(url, {"username": "alice", "password": "wrong"})
        # Even the correct password is refused while locked.
        response = self.client.post(url, {"username": "alice", "password": PASSWORD})
        self.assertEqual(response.status_code, 429)
        self.assertContains(response, "Too many failed sign-in attempts", status_code=429)
        self.assertTrue(AuditEvent.objects.filter(action=AuditAction.LOGIN_LOCKED).exists())
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_login_requires_csrf_token(self):
        strict = Client(enforce_csrf_checks=True)
        response = strict.post(reverse("accounts:login"), {"username": "alice", "password": PASSWORD})
        self.assertEqual(response.status_code, 403)

    def test_logout_requires_post_and_is_audited(self):
        self.client.force_login(self.user)
        self.assertEqual(self.client.get(reverse("accounts:logout")).status_code, 405)
        response = self.client.post(reverse("accounts:logout"))
        self.assertRedirects(response, reverse("accounts:login"))
        self.assertTrue(AuditEvent.objects.filter(action=AuditAction.LOGOUT).exists())

    def test_session_cookie_is_httponly(self):
        response = self.client.post(reverse("accounts:login"), {"username": "alice", "password": PASSWORD})
        self.assertTrue(response.cookies["sessionid"]["httponly"])


class UserManagementPermissionTests(TestCase):
    def setUp(self):
        cache.clear()
        self.admin = make_user("admin1", Role.ADMIN)
        self.investigator = make_user("inv1", Role.INVESTIGATOR)
        self.reviewer = make_user("rev1", Role.REVIEWER)

    def test_anonymous_redirected_to_login(self):
        response = self.client.get(reverse("accounts:user_list"))
        self.assertEqual(response.status_code, 302)
        self.assertIn(reverse("accounts:login"), response["Location"])

    def test_non_admins_get_403(self):
        for user in (self.investigator, self.reviewer):
            self.client.force_login(user)
            self.assertEqual(self.client.get(reverse("accounts:user_list")).status_code, 403)
            self.assertEqual(self.client.get(reverse("accounts:user_create")).status_code, 403)
            self.assertEqual(self.client.get(reverse("accounts:user_update", args=[self.admin.pk])).status_code, 403)

    def test_admin_can_list_and_search_users(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("accounts:user_list"), {"q": "inv1"})
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "inv1")
        self.assertNotContains(response, "rev1")


class UserManagementActionTests(TestCase):
    def setUp(self):
        cache.clear()
        self.admin = make_user("admin1", Role.ADMIN)
        self.client.force_login(self.admin)

    def test_admin_creates_user_with_role_and_audit(self):
        response = self.client.post(
            reverse("accounts:user_create"),
            {
                "username": "newinv",
                "first_name": "New",
                "last_name": "Investigator",
                "email": "new@example.org",
                "role": Role.INVESTIGATOR,
                "password1": PASSWORD,
                "password2": PASSWORD,
            },
        )
        self.assertRedirects(response, reverse("accounts:user_list"))
        created = User.objects.get(username="newinv")
        self.assertEqual(created.role, Role.INVESTIGATOR)
        self.assertTrue(created.check_password(PASSWORD))
        self.assertTrue(AuditEvent.objects.filter(action=AuditAction.USER_CREATED, target="newinv").exists())

    def test_weak_password_is_rejected(self):
        response = self.client.post(
            reverse("accounts:user_create"),
            {"username": "weak", "email": "w@example.org", "role": Role.REVIEWER, "password1": "12345", "password2": "12345"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(username="weak").exists())

    def test_admin_can_change_another_users_role(self):
        target = make_user("target", Role.REVIEWER)
        response = self.client.post(
            reverse("accounts:user_update", args=[target.pk]),
            {"first_name": "", "last_name": "", "email": "t@example.org", "role": Role.INVESTIGATOR, "is_active": "on"},
        )
        self.assertRedirects(response, reverse("accounts:user_list"))
        target.refresh_from_db()
        self.assertEqual(target.role, Role.INVESTIGATOR)
        self.assertTrue(AuditEvent.objects.filter(action=AuditAction.USER_UPDATED, target="target").exists())

    def test_admin_cannot_demote_or_disable_themselves(self):
        response = self.client.post(
            reverse("accounts:user_update", args=[self.admin.pk]),
            {"first_name": "", "last_name": "", "email": "a@example.org", "role": Role.REVIEWER, "is_active": "on"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "cannot remove your own administrator access")
        self.admin.refresh_from_db()
        self.assertEqual(self.admin.role, Role.ADMIN)

    def test_disabled_user_cannot_sign_in(self):
        target = make_user("target", Role.REVIEWER)
        target.is_active = False
        target.save()
        other = Client()
        response = other.post(reverse("accounts:login"), {"username": "target", "password": PASSWORD})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("_auth_user_id", other.session)


class PasswordChangeTests(TestCase):
    def test_user_can_change_password_and_it_is_audited(self):
        user = make_user("alice", Role.INVESTIGATOR)
        self.client.force_login(user)
        new_password = "An0ther-Long-Passphrase#7"
        response = self.client.post(
            reverse("accounts:password_change"),
            {"old_password": PASSWORD, "new_password1": new_password, "new_password2": new_password},
        )
        self.assertRedirects(response, reverse("core:dashboard"))
        user.refresh_from_db()
        self.assertTrue(user.check_password(new_password))
        self.assertTrue(AuditEvent.objects.filter(action=AuditAction.PASSWORD_CHANGED).exists())
