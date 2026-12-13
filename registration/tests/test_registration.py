"""Phase 7: public registration, email OTP verification, activation, login rules and administrator controls."""

from __future__ import annotations

import re
from datetime import timedelta
from unittest import mock

from django.core import mail
from django.core.cache import cache
from django.core.management import call_command
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from accounts.models import Role, User
from audit.models import AuditEvent
from registration import services
from registration.models import EmailOTP, RegistrationProfile, Status

PASSWORD = "Gold-Eye-Passphrase-93!"
GOOD = {
    "username": "newperson", "first_name": "New", "last_name": "Person", "email": "new.person@example.org",
    "password1": PASSWORD, "password2": PASSWORD,
}


def code_from_mail(message=None) -> str:
    message = message or mail.outbox[-1]
    found = re.findall(r"(?<!\d)(\d{6})(?!\d)", message.body)
    assert len(found) == 1, message.body
    return found[0]


@override_settings(REGISTRATION_ENABLED=True)
class Base(TestCase):
    def setUp(self):
        cache.clear()
        self.addCleanup(cache.clear)
        self.admin = User.objects.create_user("admin1", password=PASSWORD, role=Role.ADMIN, email="admin1@example.org")
        self.inv = User.objects.create_user("inv1", password=PASSWORD, role=Role.INVESTIGATOR, email="inv1@example.org")

    def register(self, **over):
        data = {**GOOD, **over}
        return self.client.post(reverse("registration:register"), data)

    def make_pending(self, **over):
        self.register(**over)
        user = User.objects.get(username=over.get("username", GOOD["username"]))
        return user, code_from_mail()

    def verify(self, email, code):
        return self.client.post(reverse("registration:verify"), {"email": email, "code": code})


class RegistrationTests(Base):
    def test_valid_registration_creates_inactive_reviewer_and_emails_code(self):
        r = self.register()
        self.assertRedirects(r, reverse("registration:verify"))
        user = User.objects.get(username="newperson")
        self.assertFalse(user.is_active)
        self.assertEqual(user.role, Role.REVIEWER)
        self.assertFalse(user.is_staff or user.is_superuser)
        self.assertEqual(user.email, "new.person@example.org")
        self.assertTrue(user.check_password(PASSWORD))
        self.assertNotIn(PASSWORD, user.password)
        self.assertEqual(user.registration.status, Status.PENDING)
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, ["new.person@example.org"])
        self.assertNotIn(PASSWORD, mail.outbox[0].body)
        self.assertIn("10 minutes", mail.outbox[0].body)

    def test_form_has_no_role_field_and_sign_up_page_renders(self):
        r = self.client.get(reverse("registration:register"))
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("role", r.context["form"].fields)
        for label in ("Username", "First name", "Last name", "Email address", "Password", "Confirm password"):
            self.assertContains(r, label)
        self.assertContains(r, reverse("accounts:login"))
        self.assertContains(r, "csrfmiddlewaretoken")

    def test_browser_cannot_choose_role_or_privileges(self):
        for role in ("admin", "investigator", "Administrator", "ADMIN"):
            User.objects.filter(username="newperson").delete()
            RegistrationProfile.objects.all().delete()
            cache.clear()
            self.register(role=role, is_superuser="on", is_staff="on", is_active="on")
            user = User.objects.get(username="newperson")
            self.assertEqual(user.role, Role.REVIEWER, role)
            self.assertFalse(user.is_superuser or user.is_staff or user.is_active, role)

    def test_duplicate_username_is_refused_case_insensitively(self):
        for name in ("admin1", "ADMIN1", "Inv1"):
            r = self.register(username=name, email=f"x{name}@example.org")
            self.assertEqual(r.status_code, 200)
            self.assertContains(r, "already taken")
        self.assertEqual(User.objects.count(), 2)
        self.assertEqual(len(mail.outbox), 0)

    def test_duplicate_email_creates_nothing_and_looks_identical_to_success(self):
        first = self.register()
        mail.outbox.clear()
        cache.clear()
        again = self.client.post(reverse("registration:register"), {**GOOD, "username": "someoneelse"})
        existing = self.client.post(reverse("registration:register"), {**GOOD, "username": "third", "email": "ADMIN1@example.org"})
        self.assertEqual((first.status_code, first.url), (again.status_code, again.url))
        self.assertEqual((first.status_code, first.url), (existing.status_code, existing.url))
        self.assertFalse(User.objects.filter(username__in=["someoneelse", "third"]).exists())
        self.assertEqual(User.objects.filter(email__iexact="new.person@example.org").count(), 1)
        # The same page and message are shown either way
        msgs = lambda resp: [str(m) for m in resp.wsgi_request._messages][-1:]
        self.assertEqual(msgs(first), msgs(again))
        # The owner of an existing address gets a notice, and no code
        notice = [m for m in mail.outbox if m.to == ["admin1@example.org"]]
        self.assertEqual(len(notice), 1)
        self.assertNotRegex(notice[0].body, r"(?<!\d)\d{6}(?!\d)")
        self.assertIn("already in use", notice[0].body)

    def test_notice_email_is_limited_to_one_per_hour_per_address(self):
        for i in range(3):
            self.register(username=f"u{i}", email="admin1@example.org")
        self.assertEqual(len([m for m in mail.outbox if m.to == ["admin1@example.org"]]), 1)

    def test_invalid_passwords_are_rejected(self):
        cases = {
            "short": "Ab1!",
            "common": "password123",
            "numeric": "83746519283746",
            "like the username": "newperson",
            "like the email": "new.person@example.org",
        }
        for name, pw in cases.items():
            r = self.register(password1=pw, password2=pw)
            self.assertEqual(r.status_code, 200, name)
            self.assertTrue(r.context["form"].errors.get("password1"), name)
        self.assertFalse(User.objects.filter(username="newperson").exists())
        r = self.register(password2="Different-Pass-77!")
        self.assertIn("password2", r.context["form"].errors)

    def test_field_validation(self):
        for field in ("username", "first_name", "last_name", "email", "password1", "password2"):
            r = self.register(**{field: ""})
            self.assertIn(field, r.context["form"].errors, field)
        for bad in ("has space", "semi;colon", "<script>", "x" * 151):
            self.assertIn("username", self.register(username=bad).context["form"].errors, bad)
        self.assertIn("email", self.register(email="not-an-email").context["form"].errors)
        self.assertIn("username", self.register(username="Administrator").context["form"].errors)
        self.assertEqual(User.objects.filter(username="newperson").count(), 0)

    def test_honeypot_creates_nothing_but_looks_normal(self):
        r = self.register(website="http://spam.example")
        self.assertRedirects(r, reverse("registration:verify"))
        self.assertFalse(User.objects.filter(username="newperson").exists())
        self.assertEqual(len(mail.outbox), 0)

    def test_registration_rate_limit(self):
        for i in range(10):
            self.assertEqual(self.register(username=f"user{i}", email=f"u{i}@example.org").status_code, 302)
        r = self.register(username="onemore", email="more@example.org")
        self.assertEqual(r.status_code, 429)
        self.assertFalse(User.objects.filter(username="onemore").exists())

    def test_signed_in_users_are_sent_home(self):
        self.client.force_login(self.admin)
        for name in ("register", "verify", "resend"):
            self.assertEqual(self.client.get(reverse(f"registration:{name}")).status_code, 302)

    def test_email_failure_keeps_account_and_shows_safe_message(self):
        with mock.patch("registration.services.send_mail", side_effect=OSError("smtp down")):
            with self.assertLogs("snakeeyes.registration", level="ERROR") as logs:
                r = self.register()
        self.assertRedirects(r, reverse("registration:verify"), fetch_redirect_response=False)
        self.assertTrue(User.objects.filter(username="newperson", is_active=False).exists())
        self.assertNotIn("smtp down", "\n".join(logs.output))
        later = self.client.get(reverse("registration:verify"))
        self.assertContains(later, "could not send the email")

    def test_nothing_sensitive_is_logged_or_audited(self):
        with self.assertLogs(level="DEBUG") as logs:
            import logging
            logging.getLogger("probe").debug("start")
            _, code = self.make_pending()
            self.verify(GOOD["email"], "000000")
            self.verify(GOOD["email"], code)
        blob = "\n".join(logs.output)
        for secret in (PASSWORD, code, GOOD["email"]):
            self.assertNotIn(secret, blob)
        events = "\n".join(f"{e.action}|{e.target}|{e.detail}|{e.actor_label}" for e in AuditEvent.objects.all())
        for secret in (PASSWORD, code, GOOD["email"]):
            self.assertNotIn(secret, events)
        self.assertTrue(AuditEvent.objects.filter(action="registration.created").exists())
        self.assertTrue(AuditEvent.objects.filter(action="registration.verified").exists())


class VerificationTests(Base):
    def test_correct_code_activates_automatically(self):
        user, code = self.make_pending()
        r = self.verify(GOOD["email"], code)
        self.assertRedirects(r, reverse("registration:activated"))
        user.refresh_from_db()
        self.assertTrue(user.is_active)
        self.assertEqual(user.role, Role.REVIEWER)
        self.assertEqual(user.registration.status, Status.VERIFIED)
        self.assertIsNotNone(user.registration.verified_at)
        self.assertNotIn("_auth_user_id", self.client.session)  # verifying does not sign anyone in
        page = self.client.get(reverse("registration:activated"))
        self.assertContains(page, "Account activated")
        self.assertContains(page, reverse("accounts:login"))

    def test_activated_user_can_sign_in_as_reviewer(self):
        user, code = self.make_pending()
        self.verify(GOOD["email"], code)
        self.assertTrue(self.client.login(username="newperson", password=PASSWORD))
        r = self.client.get(reverse("core:dashboard"))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.context["user"].role, Role.REVIEWER)
        self.assertEqual(self.client.get(reverse("accounts:user_list")).status_code, 403)
        self.assertEqual(self.client.get(reverse("threats:create")).status_code, 403)  # read-only

    def test_code_is_random_six_digits_stored_only_as_a_hash(self):
        codes = set()
        for i in range(8):
            _, code = self.make_pending(username=f"u{i}", email=f"u{i}@example.org")
            self.assertRegex(code, r"^\d{6}$")
            codes.add(code)
            otp = EmailOTP.objects.latest("id")
            self.assertNotEqual(otp.code_hash, code)
            self.assertEqual(len(otp.code_hash), 64)
            self.assertNotIn(code, f"{otp.salt}{otp.code_hash}")
        self.assertGreater(len(codes), 4)
        fields = [f.name for f in EmailOTP._meta.fields]
        self.assertNotIn("code", fields)

    def test_code_expires_after_ten_minutes(self):
        user, code = self.make_pending()
        otp = EmailOTP.objects.get()
        self.assertAlmostEqual((otp.expires_at - otp.created_at).total_seconds(), 600, delta=5)
        EmailOTP.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
        r = self.verify(GOOD["email"], code)
        self.assertContains(r, services.GENERIC_FAILURE)
        user.refresh_from_db()
        self.assertFalse(user.is_active)

    def test_code_cannot_be_reused(self):
        user, code = self.make_pending()
        self.assertEqual(self.verify(GOOD["email"], code).status_code, 302)
        r = self.verify(GOOD["email"], code)
        self.assertContains(r, services.GENERIC_FAILURE)
        self.assertEqual(EmailOTP.objects.filter(consumed_at__isnull=False).count(), 1)

    def test_deactivated_after_use_cannot_be_reactivated_with_old_code(self):
        user, code = self.make_pending()
        self.verify(GOOD["email"], code)
        user.is_active = False
        user.save()
        self.verify(GOOD["email"], code)
        user.refresh_from_db()
        self.assertFalse(user.is_active)

    def test_wrong_code_is_rejected_with_a_generic_message(self):
        user, code = self.make_pending()
        wrong = "000000" if code != "000000" else "111111"
        r = self.verify(GOOD["email"], wrong)
        self.assertEqual(r.status_code, 200)
        self.assertContains(r, services.GENERIC_FAILURE)
        user.refresh_from_db()
        self.assertFalse(user.is_active)
        self.assertEqual(EmailOTP.objects.get().attempts, 1)

    def test_attempt_limit_per_code_kills_the_code_even_for_the_right_answer(self):
        user, code = self.make_pending()
        wrong = "000000" if code != "000000" else "111111"
        for _ in range(5):
            self.verify(GOOD["email"], wrong)
        self.assertIsNotNone(EmailOTP.objects.get().invalidated_at)
        r = self.verify(GOOD["email"], code)
        self.assertContains(r, services.GENERIC_FAILURE)
        user.refresh_from_db()
        self.assertFalse(user.is_active)

    def test_account_lock_after_repeated_failures_across_new_codes(self):
        user, _ = self.make_pending()
        for round_ in range(2):
            profile = RegistrationProfile.objects.get()
            RegistrationProfile.objects.update(last_code_sent_at=timezone.now() - timedelta(minutes=5))
            self.client.post(reverse("registration:resend"), {"email": GOOD["email"]})
            for _i in range(5):
                self.verify(GOOD["email"], "000000" if code_from_mail() != "000000" else "111111")
        profile = RegistrationProfile.objects.get()
        self.assertIsNotNone(profile.locked_until)
        good = code_from_mail()
        r = self.verify(GOOD["email"], good)  # the right code is refused while locked
        self.assertContains(r, services.GENERIC_FAILURE)
        self.assertFalse(User.objects.get(pk=user.pk).is_active)
        # After the lock ends a fresh code works again
        RegistrationProfile.objects.update(locked_until=timezone.now() - timedelta(seconds=1), last_code_sent_at=timezone.now() - timedelta(minutes=5),
                                           send_window_started_at=None, send_count=0)
        self.client.post(reverse("registration:resend"), {"email": GOOD["email"]})
        self.assertEqual(self.verify(GOOD["email"], code_from_mail()).status_code, 302)
        self.assertTrue(User.objects.get(pk=user.pk).is_active)

    def test_unknown_email_gets_the_same_answer(self):
        self.make_pending()
        known = self.verify(GOOD["email"], "000000")
        unknown = self.verify("nobody@example.org", "000000")
        self.assertEqual(known.status_code, unknown.status_code)
        self.assertContains(unknown, services.GENERIC_FAILURE)

    def test_a_code_only_works_for_its_own_account(self):
        _, code_a = self.make_pending(username="a", email="a@example.org")
        self.make_pending(username="b", email="b@example.org")
        self.verify("b@example.org", code_a)
        self.assertFalse(User.objects.get(username="b").is_active)
        self.assertFalse(User.objects.get(username="a").is_active)

    def test_input_forms_and_email_case(self):
        user, code = self.make_pending()
        for bad in ("12345", "1234567", "abcdef", "12 34 5a", "", "１２３４５６"):
            self.assertEqual(self.verify(GOOD["email"], bad).status_code, 200, bad)
        self.assertEqual(EmailOTP.objects.get().attempts, 0)  # malformed input never reaches the code check
        r = self.verify(GOOD["email"].upper(), f"{code[:3]} {code[3:]}")  # case and spaces are forgiven
        self.assertEqual(r.status_code, 302)

    def test_email_is_prefilled_from_the_session_only(self):
        self.register()
        self.assertContains(self.client.get(reverse("registration:verify")), GOOD["email"])
        self.assertNotContains(self.client.get(reverse("registration:verify"), {"email": "x@example.org"}), "x@example.org")

    def test_blocked_or_admin_activated_accounts_cannot_use_codes(self):
        user, code = self.make_pending()
        RegistrationProfile.objects.update(status=Status.BLOCKED)
        self.assertContains(self.verify(GOOD["email"], code), services.GENERIC_FAILURE)
        self.assertFalse(User.objects.get(pk=user.pk).is_active)

    def test_verify_rate_limit_per_address(self):
        for _ in range(30):
            self.verify("nobody@example.org", "000000")
        self.assertEqual(self.verify("nobody@example.org", "000000").status_code, 429)

    def test_verify_does_not_change_existing_accounts(self):
        self.make_pending()
        before = list(User.objects.filter(username__in=["admin1", "inv1"]).values_list("username", "role", "is_active", "password"))
        self.verify("admin1@example.org", "123456")
        self.assertEqual(before, list(User.objects.filter(username__in=["admin1", "inv1"]).values_list("username", "role", "is_active", "password")))


class ResendTests(Base):
    def resend(self, email=GOOD["email"]):
        return self.client.post(reverse("registration:resend"), {"email": email})

    def test_resend_sends_new_code_and_kills_the_old_one(self):
        user, old = self.make_pending()
        RegistrationProfile.objects.update(last_code_sent_at=timezone.now() - timedelta(minutes=2))
        r = self.resend()
        self.assertRedirects(r, reverse("registration:verify"))
        self.assertEqual(len(mail.outbox), 2)
        new = code_from_mail()
        if new == old:  # one-in-a-million; make the check meaningful
            self.skipTest("identical random codes")
        self.assertContains(self.verify(GOOD["email"], old), services.GENERIC_FAILURE)
        self.assertEqual(self.verify(GOOD["email"], new).status_code, 302)
        self.assertTrue(User.objects.get(pk=user.pk).is_active)

    def test_cooldown(self):
        self.make_pending()
        self.resend()
        self.assertEqual(len(mail.outbox), 1)  # too soon: nothing sent
        RegistrationProfile.objects.update(last_code_sent_at=timezone.now() - timedelta(seconds=61))
        self.resend()
        self.assertEqual(len(mail.outbox), 2)

    def test_hourly_cap(self):
        self.make_pending()
        for _ in range(8):
            RegistrationProfile.objects.update(last_code_sent_at=timezone.now() - timedelta(minutes=2))
            self.resend()
        self.assertEqual(len(mail.outbox), 5)  # first code + 4 resends = 5 sends in the hour
        RegistrationProfile.objects.update(last_code_sent_at=timezone.now() - timedelta(minutes=2),
                                           send_window_started_at=timezone.now() - timedelta(hours=2))
        self.resend()
        self.assertEqual(len(mail.outbox), 6)

    def test_nothing_is_revealed_about_other_addresses(self):
        self.make_pending()
        mail.outbox.clear()
        messages = []
        for email in (GOOD["email"], "nobody@example.org", "admin1@example.org"):
            RegistrationProfile.objects.update(last_code_sent_at=timezone.now() - timedelta(minutes=5))
            r = self.resend(email)
            messages.append((r.status_code, r.url, [str(m) for m in r.wsgi_request._messages][-1:]))
        self.assertEqual(len({str(m) for m in messages}), 1)
        self.assertEqual([m.to for m in mail.outbox], [[GOOD["email"]]])  # only the pending address got mail

    def test_verified_accounts_get_no_code(self):
        user, code = self.make_pending()
        self.verify(GOOD["email"], code)
        mail.outbox.clear()
        self.resend()
        self.assertEqual(len(mail.outbox), 0)

    def test_resend_rate_limit_per_network(self):
        for i in range(10):
            self.assertEqual(self.resend(f"x{i}@example.org").status_code, 302)
        self.assertEqual(self.resend("x@example.org").status_code, 429)


class LoginTests(Base):
    def login(self, username="newperson", password=PASSWORD):
        return self.client.post(reverse("accounts:login"), {"username": username, "password": password})

    def test_unverified_account_cannot_sign_in(self):
        self.make_pending()
        r = self.login()
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assertContains(r, "has not been verified")
        self.assertContains(r, reverse("registration:verify"))

    def test_wrong_password_gets_the_generic_message_not_the_verification_hint(self):
        self.make_pending()
        r = self.login(password="Wrong-password-1!")
        self.assertContains(r, "Incorrect username or password")
        self.assertNotContains(r, "not been verified")
        r = self.login(username="nosuchuser")
        self.assertContains(r, "Incorrect username or password")

    def test_blocked_and_deactivated_accounts_get_the_generic_message(self):
        user, code = self.make_pending()
        RegistrationProfile.objects.update(status=Status.BLOCKED)
        self.assertContains(self.login(), "Incorrect username or password")
        RegistrationProfile.objects.update(status=Status.VERIFIED)
        self.assertContains(self.login(), "Incorrect username or password")

    def test_existing_accounts_still_sign_in(self):
        for name in ("admin1", "inv1"):
            r = self.login(name)
            self.assertRedirects(r, reverse("core:dashboard"), fetch_redirect_response=False)
            self.client.post(reverse("accounts:logout"))

    def test_existing_login_throttle_still_applies(self):
        for _ in range(5):
            self.login("admin1", "wrong-Password-1!")
        r = self.login("admin1")
        self.assertEqual(r.status_code, 429)

    def test_login_page_link_follows_the_registration_switch(self):
        self.assertContains(self.client.get(reverse("accounts:login")), reverse("registration:register"))
        with override_settings(REGISTRATION_ENABLED=False):
            self.assertNotContains(self.client.get(reverse("accounts:login")), reverse("registration:register"))

    def test_existing_investigator_permissions_are_unchanged(self):
        self.client.force_login(self.inv)
        self.assertEqual(self.client.get(reverse("threats:create")).status_code, 200)
        self.assertEqual(self.client.get(reverse("accounts:user_list")).status_code, 403)
        self.assertEqual(self.client.get(reverse("backups:list")).status_code, 403)
        self.client.force_login(self.admin)
        self.assertEqual(self.client.get(reverse("accounts:user_list")).status_code, 200)
        self.assertEqual(self.client.get(reverse("backups:list")).status_code, 200)


class AvailabilityTests(Base):
    def test_disabled_registration_creates_nothing(self):
        with override_settings(REGISTRATION_ENABLED=False):
            self.assertEqual(self.client.get(reverse("registration:register")).status_code, 503)
            self.assertEqual(self.register().status_code, 503)
        self.assertFalse(User.objects.filter(username="newperson").exists())

    def test_production_without_a_mail_server_stays_closed_and_never_logs_codes(self):
        console = {"default": {"BACKEND": "django.core.mail.backends.console.EmailBackend"}}
        smtp_no_host = {"default": {"BACKEND": "django.core.mail.backends.smtp.EmailBackend", "OPTIONS": {"host": ""}}}
        for mailers in (console, smtp_no_host):
            with override_settings(MAILERS=mailers, DEBUG=False):
                self.assertFalse(services.email_ready())
                self.assertEqual(self.register().status_code, 503)
        with override_settings(MAILERS=console, DEBUG=True):
            self.assertTrue(services.email_ready())
        smtp = {"default": {"BACKEND": "django.core.mail.backends.smtp.EmailBackend", "OPTIONS": {"host": "smtp.example.org"}}}
        with override_settings(MAILERS=smtp, DEBUG=False):
            self.assertTrue(services.email_ready())

    def test_closed_page_status_does_not_hide_login(self):
        with override_settings(REGISTRATION_ENABLED=False):
            self.assertContains(self.client.get(reverse("registration:register")), reverse("accounts:login"), status_code=503)


class AdminControlTests(Base):
    def setUp(self):
        super().setUp()
        self.pending, self.code = self.make_pending()
        self.verified, vcode = self.make_pending(username="verified1", email="v1@example.org")
        self.verify("v1@example.org", vcode)
        self.client.force_login(self.admin)

    def test_list_shows_status_and_origin(self):
        r = self.client.get(reverse("accounts:user_list"))
        self.assertContains(r, "Awaiting email verification")
        self.assertContains(r, "Email verified")
        self.assertContains(r, "Admin-created")

    def test_list_filters(self):
        def names(**p):
            return {u.username for u in self.client.get(reverse("accounts:user_list"), p).context["users"]}
        self.assertEqual(names(status="pending"), {"newperson"})
        self.assertEqual(names(status="verified"), {"verified1"})
        self.assertEqual(names(status="public"), {"newperson", "verified1"})
        self.assertEqual(names(status="admin"), {"admin1", "inv1"})
        self.assertEqual(names(status="blocked"), set())
        self.assertEqual(len(names()), 4)
        self.assertEqual(names(status="'; DROP TABLE x"), {"admin1", "inv1", "newperson", "verified1"})

    def test_only_administrators_see_the_list_and_deactivate(self):
        for user in (self.inv, User.objects.get(username="verified1")):
            self.client.force_login(user)
            self.assertEqual(self.client.get(reverse("accounts:user_list")).status_code, 403)
            self.assertEqual(self.client.post(reverse("registration:deactivate", args=[self.inv.pk])).status_code, 403)
        self.client.logout()
        self.assertEqual(self.client.post(reverse("registration:deactivate", args=[self.inv.pk])).status_code, 302)
        self.assertTrue(User.objects.get(pk=self.inv.pk).is_active)

    def test_deactivate_requires_post(self):
        self.assertEqual(self.client.get(reverse("registration:deactivate", args=[self.verified.pk])).status_code, 405)

    def test_deactivate_verified_user(self):
        r = self.client.post(reverse("registration:deactivate", args=[self.verified.pk]))
        self.assertRedirects(r, reverse("accounts:user_list"))
        self.assertFalse(User.objects.get(pk=self.verified.pk).is_active)
        self.assertTrue(AuditEvent.objects.filter(action="user.deactivated", target="verified1", actor=self.admin).exists())
        self.client.logout()
        r = self.client.post(reverse("accounts:login"), {"username": "verified1", "password": PASSWORD})
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_deactivated_user_is_signed_out_of_existing_sessions(self):
        other = self.client_class()
        other.force_login(self.verified)
        self.assertEqual(other.get(reverse("core:dashboard")).status_code, 200)
        self.client.post(reverse("registration:deactivate", args=[self.verified.pk]))
        self.assertEqual(other.get(reverse("core:dashboard")).status_code, 302)

    def test_deactivating_a_pending_account_stops_its_code_from_working(self):
        self.client.post(reverse("registration:deactivate", args=[self.pending.pk]))
        self.assertEqual(RegistrationProfile.objects.get(user=self.pending).status, Status.BLOCKED)
        self.client.logout()
        self.assertContains(self.verify(GOOD["email"], self.code), services.GENERIC_FAILURE)
        self.assertFalse(User.objects.get(pk=self.pending.pk).is_active)

    def test_cannot_deactivate_yourself_or_the_last_administrator(self):
        self.client.post(reverse("registration:deactivate", args=[self.admin.pk]))
        self.assertTrue(User.objects.get(pk=self.admin.pk).is_active)
        second = User.objects.create_user("admin2", password=PASSWORD, role=Role.ADMIN)
        self.client.force_login(second)
        self.client.post(reverse("registration:deactivate", args=[self.admin.pk]))
        self.assertFalse(User.objects.get(pk=self.admin.pk).is_active)  # allowed: another admin remains
        self.client.force_login(User.objects.get(pk=self.inv.pk))
        User.objects.filter(pk=self.inv.pk).update(role=Role.ADMIN)
        self.client.post(reverse("registration:deactivate", args=[second.pk]))
        self.assertFalse(User.objects.get(pk=second.pk).is_active)
        self.assertEqual(User.objects.filter(role=Role.ADMIN, is_active=True).count(), 1)
        self.client.post(reverse("registration:deactivate", args=[self.inv.pk]))  # that is "yourself" for inv
        self.assertTrue(User.objects.get(pk=self.inv.pk).is_active)

    def test_unknown_user_is_handled(self):
        self.assertEqual(self.client.post(reverse("registration:deactivate", args=[999999])).status_code, 302)

    def test_edit_form_changes_keep_registration_state_consistent(self):
        url = reverse("accounts:user_update", args=[self.pending.pk])
        data = {"first_name": "New", "last_name": "Person", "email": GOOD["email"], "role": Role.REVIEWER, "is_active": "on"}
        self.client.post(url, data)
        self.assertEqual(RegistrationProfile.objects.get(user=self.pending).status, Status.ADMIN_ACTIVATED)
        self.assertTrue(User.objects.get(pk=self.pending.pk).is_active)
        data.pop("is_active")
        self.client.post(url, data)
        self.assertFalse(User.objects.get(pk=self.pending.pk).is_active)
        self.assertEqual(RegistrationProfile.objects.get(user=self.pending).status, Status.ADMIN_ACTIVATED)

    def test_administrators_can_still_promote_and_create_users(self):
        self.client.post(reverse("accounts:user_update", args=[self.verified.pk]),
                         {"first_name": "New", "last_name": "Person", "email": "v1@example.org", "role": Role.INVESTIGATOR, "is_active": "on"})
        self.assertEqual(User.objects.get(pk=self.verified.pk).role, Role.INVESTIGATOR)
        r = self.client.post(reverse("accounts:user_create"), {"username": "madebyadmin", "first_name": "M", "last_name": "A", "email": "m@example.org",
                                                               "role": Role.INVESTIGATOR, "password1": PASSWORD, "password2": PASSWORD})
        self.assertEqual(r.status_code, 302)
        made = User.objects.get(username="madebyadmin")
        self.assertTrue(made.is_active)
        self.assertFalse(hasattr(made, "registration") and RegistrationProfile.objects.filter(user=made).exists())

    def test_public_registration_audit_events_are_readable_and_labelled(self):
        r = self.client.get(reverse("audit:list"))
        self.assertEqual(r.status_code, 200)
        self.assertContains(r, "Email verified, account activated")
        r = self.client.get(reverse("audit:activity"), {"category": "registration"})
        self.assertEqual(r.status_code, 200)


class MaintenanceTests(Base):
    def test_purge_removes_only_old_unverified_public_accounts(self):
        old, _ = self.make_pending(username="old", email="old@example.org")
        fresh, _ = self.make_pending(username="fresh", email="fresh@example.org")
        ver, code = self.make_pending(username="ver", email="ver@example.org")
        self.verify("ver@example.org", code)
        RegistrationProfile.objects.filter(user__in=[old, ver]).update(registered_at=timezone.now() - timedelta(days=30))
        self.assertEqual(services.purge_unverified(7, dry_run=True), 1)
        self.assertTrue(User.objects.filter(username="old").exists())
        call_command("purge_unverified", "--days", "7")
        self.assertFalse(User.objects.filter(username="old").exists())
        for name in ("fresh", "ver", "admin1", "inv1"):
            self.assertTrue(User.objects.filter(username=name).exists(), name)


class SettingsTests(TestCase):
    def apply(self, env, ns=None):
        from registration.settings_phase7 import apply
        ns = ns if ns is not None else {"DEBUG": False, "INSTALLED_APPS": ["django.contrib.auth"]}
        with mock.patch.dict("os.environ", env, clear=True):
            apply(ns)
        return ns

    def test_installs_the_app_once(self):
        ns = self.apply({})
        self.assertEqual(ns["INSTALLED_APPS"].count("registration"), 1)
        self.apply({}, ns)
        self.assertEqual(ns["INSTALLED_APPS"].count("registration"), 1)

    def test_smtp_from_environment_uses_mailers_and_never_hardcodes_secrets(self):
        ns = self.apply({"EMAIL_HOST": "smtp.example.org", "EMAIL_PORT": "465", "EMAIL_HOST_USER": "u", "EMAIL_HOST_PASSWORD": "pw",
                         "EMAIL_USE_SSL": "true", "DEFAULT_FROM_EMAIL": "Snake Eyes <no-reply@example.org>"})
        opts = ns["MAILERS"]["default"]["OPTIONS"]
        self.assertEqual((opts["host"], opts["port"], opts["username"], opts["password"], opts["use_ssl"], opts["use_tls"]),
                         ("smtp.example.org", 465, "u", "pw", True, False))
        self.assertEqual(ns["DEFAULT_FROM_EMAIL"], "Snake Eyes <no-reply@example.org>")
        self.assertFalse([k for k in ns if k.startswith("EMAIL_")])

    def test_tls_default_and_no_host_means_console(self):
        ns = self.apply({"EMAIL_HOST": "smtp.example.org"})
        self.assertTrue(ns["MAILERS"]["default"]["OPTIONS"]["use_tls"])
        ns = self.apply({})
        self.assertTrue(ns["MAILERS"]["default"]["BACKEND"].endswith("console.EmailBackend"))
        self.assertFalse(ns["REGISTRATION_ENABLED"])  # off by default in production
        self.assertTrue(self.apply({}, {"DEBUG": True, "INSTALLED_APPS": []})["REGISTRATION_ENABLED"])
        self.assertTrue(self.apply({"SNAKEEYES_PUBLIC_REGISTRATION": "True"})["REGISTRATION_ENABLED"])

    def test_projects_using_the_old_email_settings_keep_that_style(self):
        ns = self.apply({"EMAIL_HOST": "smtp.example.org"}, {"DEBUG": False, "INSTALLED_APPS": [], "EMAIL_BACKEND": "x", "EMAIL_HOST": "old"})
        self.assertEqual(ns["EMAIL_HOST"], "smtp.example.org")
        self.assertNotIn("MAILERS", ns)

    def test_real_settings_module_is_wired_up(self):
        from django.conf import settings
        self.assertIn("registration", settings.INSTALLED_APPS)
        self.assertEqual(reverse("registration:register"), "/accounts/register/")
        self.assertEqual(reverse("accounts:login"), "/accounts/login/")
