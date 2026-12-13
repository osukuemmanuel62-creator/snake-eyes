"""Django integration tests for the scanner module.

All network access is mocked: DNS resolution and the HTTP fetcher are patched, so
these tests never contact a real host.
"""

import json
from unittest.mock import patch

from django.core.cache import cache
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from accounts.models import Role, User
from audit.models import AuditAction, AuditEvent
from scanner.http_client import FetchError
from scanner.models import AuthorizedTarget, Finding, Scan, Severity
from scanner.tests.test_engine import GOOD_HEADERS, PUBLIC, TLS_OK, response

PASSWORD = "Str0ng-Pass-Phrase!42"
URL = "https://example.com/"


def make_user(name, role):
    return User.objects.create_user(name, password=PASSWORD, role=role)


class ScannerTestCase(TestCase):
    def setUp(self):
        cache.clear()
        self.admin = make_user("admin1", Role.ADMIN)
        self.investigator = make_user("inv1", Role.INVESTIGATOR)
        self.reviewer = make_user("rev1", Role.REVIEWER)
        self.target = AuthorizedTarget.objects.create(
            pattern="example.com", description="Test site", authorization_note="Ticket 1", created_by=self.admin
        )
        resolver = patch("scanner.netguard.resolve_host", return_value=[PUBLIC])
        self.resolve = resolver.start()
        self.addCleanup(resolver.stop)

    def fetching(self, result=None, **kw):
        """Patch the HTTP fetcher with a canned response (or error)."""
        result = result if result is not None else response(tls=TLS_OK)
        patcher = patch("scanner.http_client.fetch_once", **({"side_effect": result} if isinstance(result, Exception) else {"return_value": result}))
        mock = patcher.start()
        self.addCleanup(patcher.stop)
        return mock

    def post_scan(self, url=URL, confirm=True, user=None, client=None):
        client = client or self.client
        if user:
            client.force_login(user)
        data = {"url": url}
        if confirm:
            data["confirm"] = "on"
        return client.post(reverse("scanner:scan_new"), data)

    def make_scan(self, host="example.com", findings=(), status=Scan.Status.COMPLETED, user=None):
        scan = Scan.objects.create(
            requested_by=user or self.investigator, requested_by_label="inv1", requested_url=f"https://{host}/",
            host=host, final_url=f"https://{host}/", status=status, http_status=200, response_time_ms=50,
            https_used=True, started_at=timezone.now(), finished_at=timezone.now(),
            redirect_chain=[{"url": f"https://{host}/", "status": 200, "ip": PUBLIC, "elapsed_ms": 50, "location": ""}],
            checks=[{"id": "hdr.csp", "title": "CSP", "outcome": "fail", "detail": "missing"}],
        )
        for check_id, severity, subject in findings:
            Finding.objects.create(scan=scan, check_id=check_id, subject=subject, title=f"Title {check_id}",
                                   severity=severity, description="d", impact="i", remediation="r")
        return scan


class ScanRunTests(ScannerTestCase):
    def test_investigator_can_scan_authorized_target(self):
        self.fetching(response(headers=[("Set-Cookie", "sessionid=abc; Path=/")], tls=TLS_OK))
        resp = self.post_scan(user=self.investigator)
        scan = Scan.objects.get()
        self.assertRedirects(resp, reverse("scanner:scan_detail", args=[scan.pk]))
        self.assertEqual(scan.status, Scan.Status.COMPLETED)
        self.assertEqual((scan.host, scan.http_status, scan.https_used), ("example.com", 200, True))
        self.assertTrue(scan.findings.filter(check_id="hdr.csp").exists())
        self.assertTrue(scan.findings.filter(check_id="cookie.secure", subject="sessionid", severity=Severity.HIGH).exists())
        self.assertTrue(AuditEvent.objects.filter(action=AuditAction.SCAN_RUN, target="example.com").exists())

    def test_scan_detail_explains_findings(self):
        self.fetching()
        self.post_scan(user=self.investigator)
        resp = self.client.get(reverse("scanner:scan_detail", args=[Scan.objects.get().pk]))
        self.assertContains(resp, "Potential impact")
        self.assertContains(resp, "Recommended remediation")
        self.assertContains(resp, "curl -s -D -")
        self.assertContains(resp, "Not tested by this scan")

    def test_confirmation_checkbox_is_required(self):
        self.fetching()
        resp = self.post_scan(confirm=False, user=self.investigator)
        self.assertContains(resp, "Confirm that you are authorized")
        self.assertEqual(Scan.objects.count(), 0)

    def test_reviewer_cannot_scan_but_can_open_page(self):
        self.client.force_login(self.reviewer)
        page = self.client.get(reverse("scanner:scan_new"))
        self.assertContains(page, "Read-only account")
        self.assertEqual(self.post_scan().status_code, 403)
        self.assertEqual(Scan.objects.count(), 0)

    def test_anonymous_users_are_redirected_everywhere(self):
        scan = self.make_scan()
        for name, args in [("scan_new", []), ("history", []), ("compare", []), ("scan_detail", [scan.pk]),
                           ("report_html", [scan.pk]), ("report_json", [scan.pk]), ("report_print", [scan.pk]),
                           ("target_list", []), ("target_create", []), ("target_update", [self.target.pk])]:
            resp = self.client.get(reverse(f"scanner:{name}", args=args))
            self.assertEqual(resp.status_code, 302, name)
            self.assertIn(reverse("accounts:login"), resp["Location"])

    def test_scan_post_requires_csrf_token(self):
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.investigator)
        resp = strict.post(reverse("scanner:scan_new"), {"url": URL, "confirm": "on"})
        self.assertEqual(resp.status_code, 403)

    def test_cookie_values_and_secrets_are_never_stored(self):
        self.fetching(response(headers=GOOD_HEADERS + [("Set-Cookie", "sessionid=SECRETVALUE999; Path=/")], tls=TLS_OK))
        self.post_scan(user=self.investigator)
        scan = Scan.objects.get()
        dump = json.dumps(scan.response_headers) + "".join(f.evidence + f.reproduce + f.title for f in scan.findings.all())
        self.assertNotIn("SECRETVALUE999", dump)
        self.assertIn("value not stored", dump)

    def test_failed_request_is_saved_as_failed_scan(self):
        self.fetching(FetchError("The connection timed out."))
        resp = self.post_scan(user=self.investigator)
        scan = Scan.objects.get()
        self.assertEqual(scan.status, Scan.Status.FAILED)
        self.assertIn("timed out", scan.error_message)
        page = self.client.get(resp["Location"])
        self.assertContains(page, "could not be completed")

    def test_unexpected_errors_do_not_leak_internals(self):
        with patch("scanner.services.engine.run_scan", side_effect=RuntimeError("boom /srv/secret/path")):
            with self.assertLogs("snakeeyes.scanner", level="ERROR"):
                resp = self.post_scan(user=self.investigator)
        scan = Scan.objects.get()
        self.assertEqual(scan.status, Scan.Status.FAILED)
        self.assertNotIn("secret", scan.error_message)
        self.assertNotContains(self.client.get(resp["Location"]), "/srv/secret")


class ScanRejectionTests(ScannerTestCase):
    def test_unauthorized_host_is_rejected_without_any_network_call(self):
        fetch = self.fetching()
        resp = self.post_scan("https://not-listed.example.net/", user=self.investigator)
        self.assertContains(resp, "not on the authorized target list")
        fetch.assert_not_called()
        self.resolve.assert_not_called()
        self.assertEqual(Scan.objects.count(), 0)
        self.assertTrue(AuditEvent.objects.filter(action=AuditAction.SCAN_REJECTED).exists())

    def test_invalid_urls_are_rejected(self):
        fetch = self.fetching()
        for bad in ("ftp://example.com/", "file:///etc/passwd", "https://user:pw@example.com/", "http://2130706433/", "not a url"):
            resp = self.post_scan(bad, user=self.investigator)
            self.assertEqual(resp.status_code, 200, bad)
            self.assertTrue(resp.context["form"].errors.get("url"), bad)
        fetch.assert_not_called()
        self.assertEqual(Scan.objects.count(), 0)

    def test_authorized_host_resolving_to_private_address_is_rejected(self):
        self.resolve.return_value = ["10.0.0.5"]
        fetch = self.fetching()
        resp = self.post_scan(user=self.investigator)
        self.assertContains(resp, "loopback or private")
        fetch.assert_not_called()
        self.assertEqual(Scan.objects.count(), 0)  # the provisional row is removed

    def test_metadata_address_is_rejected(self):
        self.resolve.return_value = ["169.254.169.254"]
        fetch = self.fetching()
        resp = self.post_scan(user=self.investigator)
        self.assertContains(resp, "metadata")
        fetch.assert_not_called()

    def test_lab_target_needs_global_lab_mode(self):
        AuthorizedTarget.objects.create(pattern="lab.test", description="lab", authorization_note="mine", allow_lab=True)
        self.resolve.return_value = ["127.0.0.1"]
        fetch = self.fetching()
        resp = self.post_scan("http://lab.test/", user=self.investigator)
        self.assertContains(resp, "loopback or private")
        with override_settings(SCANNER_LAB_MODE=True):
            resp = self.post_scan("http://lab.test/", user=self.investigator)
            self.assertEqual(resp.status_code, 302)
        fetch.assert_called_once()

    def test_disabled_target_cannot_be_scanned(self):
        self.target.is_active = False
        self.target.save()
        self.fetching()
        resp = self.post_scan(user=self.investigator)
        self.assertIn("not on the authorized target list", str(resp.context["form"].errors))

    @override_settings(SCANNER_RATE_LIMIT_PER_HOUR=2)
    def test_rate_limit(self):
        self.fetching()
        self.make_scan(user=self.investigator)
        self.make_scan(user=self.investigator)
        resp = self.post_scan(user=self.investigator)
        self.assertContains(resp, "Rate limit reached")
        self.assertEqual(Scan.objects.count(), 2)

    @override_settings(SCANNER_MAX_CONCURRENT=1)
    def test_concurrency_limit(self):
        self.fetching()
        self.make_scan(status=Scan.Status.RUNNING, user=self.admin)
        resp = self.post_scan(user=self.investigator)
        self.assertContains(resp, "busy")


class HistoryAndCompareTests(ScannerTestCase):
    def setUp(self):
        super().setUp()
        self.client.force_login(self.reviewer)
        self.old = self.make_scan(findings=[("hdr.csp", Severity.MEDIUM, ""), ("hdr.xcto", Severity.LOW, ""), ("hdr.referrer", Severity.LOW, "")])
        self.new = self.make_scan(findings=[("hdr.csp", Severity.HIGH, ""), ("hdr.referrer", Severity.LOW, ""), ("hdr.permissions", Severity.INFO, "")])

    def test_history_lists_scans_with_severity_counts(self):
        resp = self.client.get(reverse("scanner:history"))
        self.assertContains(resp, f"#{self.new.pk}")
        scans = {s.pk: s for s in resp.context["scans"]}
        self.assertEqual((scans[self.old.pk].n_medium, scans[self.old.pk].n_low, scans[self.old.pk].n_total), (1, 2, 3))

    def test_history_filters(self):
        self.make_scan(host="other.example.org")
        resp = self.client.get(reverse("scanner:history"), {"host": "other"})
        self.assertEqual([s.host for s in resp.context["scans"]], ["other.example.org"])
        resp = self.client.get(reverse("scanner:history"), {"status": "failed"})
        self.assertEqual(len(resp.context["scans"]), 0)
        resp = self.client.get(reverse("scanner:history"), {"status": "'; DROP TABLE x"})
        self.assertEqual(resp.status_code, 200)

    def test_compare_shows_added_resolved_and_changed(self):
        resp = self.client.get(reverse("scanner:compare"), {"a": self.new.pk, "b": self.old.pk})  # order does not matter
        diff = resp.context["diff"]
        self.assertEqual(resp.context["old"], self.old)
        self.assertEqual([f.check_id for f in diff["added"]], ["hdr.permissions"])
        self.assertEqual([f.check_id for f in diff["resolved"]], ["hdr.xcto"])
        self.assertEqual([(b.severity, a.severity) for b, a in diff["changed"]], [(Severity.MEDIUM, Severity.HIGH)])
        self.assertEqual(len(diff["unchanged"]), 1)

    def test_compare_rejects_bad_input(self):
        for params in ({}, {"a": "x", "b": "y"}, {"a": self.old.pk, "b": self.old.pk}, {"a": self.old.pk, "b": 99999}):
            resp = self.client.get(reverse("scanner:compare"), params)
            self.assertRedirects(resp, reverse("scanner:history"), msg_prefix=str(params))

    def test_detail_links_to_previous_scan(self):
        resp = self.client.get(reverse("scanner:scan_detail", args=[self.new.pk]))
        self.assertEqual(resp.context["previous"], self.old)


class ReportTests(ScannerTestCase):
    def setUp(self):
        super().setUp()
        self.client.force_login(self.reviewer)
        self.scan = self.make_scan(findings=[("hdr.csp", Severity.MEDIUM, "")])
        Finding.objects.filter(scan=self.scan).update(evidence="<script>alert(1)</script>")

    def test_json_report_is_valid_and_complete(self):
        resp = self.client.get(reverse("scanner:report_json", args=[self.scan.pk]))
        self.assertIn("attachment", resp["Content-Disposition"])
        self.assertEqual(resp["Cache-Control"], "no-store")
        data = json.loads(resp.content)
        self.assertEqual(data["scan"]["host"], "example.com")
        self.assertEqual(data["summary"]["Medium"], 1)
        self.assertEqual(data["findings"][0]["check_id"], "hdr.csp")
        self.assertTrue(data["not_tested"])

    def test_html_report_is_escaped_attachment(self):
        resp = self.client.get(reverse("scanner:report_html", args=[self.scan.pk]))
        self.assertIn(f"snakeeyes-scan-{self.scan.pk}.html", resp["Content-Disposition"])
        self.assertNotContains(resp, "<script>alert(1)</script>")
        self.assertContains(resp, "&lt;script&gt;alert(1)&lt;/script&gt;")
        self.assertNotContains(resp, "data-print")

    def test_print_view_offers_pdf_saving(self):
        resp = self.client.get(reverse("scanner:report_print", args=[self.scan.pk]))
        self.assertContains(resp, "data-print")
        self.assertNotIn("Content-Disposition", resp)

    def test_exports_are_audited(self):
        self.client.get(reverse("scanner:report_json", args=[self.scan.pk]))
        self.assertTrue(AuditEvent.objects.filter(action=AuditAction.REPORT_EXPORTED, detail="json").exists())

    def test_missing_scan_is_404(self):
        self.assertEqual(self.client.get(reverse("scanner:report_json", args=[99999])).status_code, 404)


class TargetManagementTests(ScannerTestCase):
    def data(self, **extra):
        base = {"pattern": "New.Example.ORG", "description": "d", "authorization_note": "approved by X", "is_active": "on"}
        base.update(extra)
        return base

    def test_admin_creates_and_normalises_target(self):
        self.client.force_login(self.admin)
        resp = self.client.post(reverse("scanner:target_create"), self.data())
        self.assertRedirects(resp, reverse("scanner:target_list"))
        target = AuthorizedTarget.objects.get(pattern="new.example.org")
        self.assertEqual(target.created_by, self.admin)
        self.assertTrue(AuditEvent.objects.filter(action=AuditAction.TARGET_CREATED, target="new.example.org").exists())

    def test_invalid_patterns_rejected(self):
        self.client.force_login(self.admin)
        for bad in ("https://example.com", "example.com/path", "*.com", "*", "*.127.0.0.1", "exa mple.com", "example.com:8080", ""):
            resp = self.client.post(reverse("scanner:target_create"), self.data(pattern=bad))
            self.assertEqual(resp.status_code, 200, bad)
            self.assertTrue(resp.context["form"].errors.get("pattern"), bad)
        self.assertEqual(AuthorizedTarget.objects.count(), 1)

    def test_wildcard_cannot_be_a_lab_target(self):
        self.client.force_login(self.admin)
        resp = self.client.post(reverse("scanner:target_create"), self.data(pattern="*.example.org", allow_lab="on"))
        self.assertTrue(resp.context["form"].errors.get("allow_lab"))

    def test_authorization_note_is_required(self):
        self.client.force_login(self.admin)
        resp = self.client.post(reverse("scanner:target_create"), self.data(authorization_note=""))
        self.assertTrue(resp.context["form"].errors.get("authorization_note"))

    def test_duplicate_target_rejected(self):
        self.client.force_login(self.admin)
        resp = self.client.post(reverse("scanner:target_create"), self.data(pattern="EXAMPLE.com"))
        self.assertTrue(resp.context["form"].errors.get("pattern"))

    def test_admin_can_disable_target(self):
        self.client.force_login(self.admin)
        resp = self.client.post(reverse("scanner:target_update", args=[self.target.pk]), self.data(pattern="example.com"))  # no is_active
        self.assertRedirects(resp, reverse("scanner:target_list"))
        self.target.refresh_from_db()
        self.assertTrue(self.target.is_active)  # data() includes is_active=on
        data = self.data(pattern="example.com")
        del data["is_active"]
        self.client.post(reverse("scanner:target_update", args=[self.target.pk]), data)
        self.target.refresh_from_db()
        self.assertFalse(self.target.is_active)
        self.assertTrue(AuditEvent.objects.filter(action=AuditAction.TARGET_UPDATED).exists())

    def test_non_admins_cannot_change_targets_but_can_view(self):
        for user in (self.investigator, self.reviewer):
            self.client.force_login(user)
            self.assertEqual(self.client.get(reverse("scanner:target_list")).status_code, 200)
            self.assertEqual(self.client.get(reverse("scanner:target_create")).status_code, 403)
            self.assertEqual(self.client.post(reverse("scanner:target_create"), self.data()).status_code, 403)
            self.assertEqual(self.client.get(reverse("scanner:target_update", args=[self.target.pk])).status_code, 403)
        self.assertEqual(AuthorizedTarget.objects.count(), 1)


class DashboardIntegrationTests(ScannerTestCase):
    def test_dashboard_uses_latest_scan_per_target(self):
        self.make_scan(findings=[("hdr.csp", Severity.MEDIUM, ""), ("hdr.xcto", Severity.LOW, "")])
        self.make_scan(findings=[("hdr.csp", Severity.MEDIUM, "")])  # newer scan of the same host
        self.make_scan(host="other.example.org", findings=[("hdr.hsts", Severity.HIGH, "")])
        self.client.force_login(self.investigator)
        ctx = self.client.get(reverse("core:dashboard")).context
        self.assertEqual(ctx["scans_total"], 3)
        self.assertEqual(ctx["targets_assessed"], 2)
        self.assertEqual(ctx["open_findings"], 2)  # 1 (latest example.com) + 1 (other)
        rows = {r["name"]: r["n"] for r in ctx["severity_rows"]}
        self.assertEqual((rows["High"], rows["Medium"], rows["Low"]), (1, 1, 0))
        self.assertEqual(len(ctx["trend"]), 3)

    def test_sidebar_links_to_scanner_for_everyone(self):
        self.client.force_login(self.reviewer)
        resp = self.client.get(reverse("core:dashboard"))
        self.assertContains(resp, f'href="{reverse("scanner:scan_new")}"')
        self.assertContains(resp, f'href="{reverse("scanner:history")}"')


class ModelTests(ScannerTestCase):
    def test_severity_counts_and_keys(self):
        scan = self.make_scan(findings=[("cookie.secure", Severity.HIGH, "sid"), ("hdr.csp", Severity.MEDIUM, "")])
        self.assertEqual(scan.severity_counts["High"], 1)
        self.assertEqual(scan.severity_counts["Critical"], 0)
        self.assertEqual(scan.top_severity, Severity.HIGH)
        finding = scan.findings.get(check_id="cookie.secure")
        self.assertEqual((finding.key, finding.severity_slug), ("cookie.secure|sid", "high"))
