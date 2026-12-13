"""Unit tests: scan engine and security checks, using a fake resolver and fake fetcher.

No real network traffic happens here. The fetcher returns canned responses, which is
exactly what the scanner's unit tests are meant to use.
"""

import unittest

from scanner.checks import HIGH, INFO, LOW, MEDIUM, parse_set_cookie
from scanner.engine import ScanConfig, ScanFailed, run_scan
from scanner.http_client import FetchError, HttpResult, TlsVerificationError
from scanner.netguard import DestinationRejected, TargetRule
from scanner.urlnorm import InvalidUrl

PUBLIC = "93.184.216.34"

GOOD_HEADERS = [
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=()"),
    ("Server", "nginx"),
]
TLS_OK = {"protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "verified": True, "days_remaining": 90,
          "not_after": "2027-02-09T00:00:00+00:00"}


def response(status=200, headers=None, tls=None, ms=42):
    return HttpResult(status=status, reason="OK", headers=list(headers or []), elapsed_ms=ms, peer_ip=PUBLIC, tls=tls)


class FakeFetcher:
    """Maps URL -> HttpResult (or an exception to raise). Records every call."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def __call__(self, url, ip, *, timeout, max_bytes, verify_tls):
        self.calls.append((url.url, ip, verify_tls))
        item = self.routes[url.url]
        if isinstance(item, list):  # sequence of results for repeated calls
            item = item.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def scan(url, routes, rules=None, resolver=None, **config):
    fetcher = FakeFetcher(routes)
    rules = rules if rules is not None else [TargetRule("example.com"), TargetRule("*.example.com")]
    outcome = run_scan(url, rules, ScanConfig(**config), resolver=resolver or (lambda h, p: [PUBLIC]), fetcher=fetcher)
    return outcome, fetcher


def ids(outcome):
    return {f.check_id for f in outcome.findings}


def finding(outcome, check_id, subject=""):
    return next(f for f in outcome.findings if f.check_id == check_id and f.subject == subject)


def record(outcome, check_id):
    return next(c for c in outcome.checks if c.id == check_id)


class HeaderCheckTests(unittest.TestCase):
    def test_hardened_site_has_no_findings(self):
        outcome, _ = scan("https://example.com/", {"https://example.com/": response(headers=GOOD_HEADERS, tls=TLS_OK)})
        self.assertEqual(outcome.findings, [])
        self.assertTrue(all(c.outcome in ("pass", "skipped") for c in outcome.checks))

    def test_missing_headers_are_reported_with_severity(self):
        outcome, _ = scan("https://example.com/", {"https://example.com/": response(tls=TLS_OK)})
        self.assertEqual(
            ids(outcome),
            {"hdr.csp", "hdr.hsts", "hdr.xcto", "hdr.xfo", "hdr.referrer", "hdr.permissions"},
        )
        self.assertEqual(finding(outcome, "hdr.csp").severity, MEDIUM)
        self.assertEqual(finding(outcome, "hdr.hsts").severity, MEDIUM)
        self.assertEqual(finding(outcome, "hdr.xcto").severity, LOW)
        self.assertEqual(finding(outcome, "hdr.permissions").severity, INFO)
        self.assertEqual(record(outcome, "hdr.csp_weak").outcome, "skipped")

    def test_findings_explain_impact_remediation_and_reproduction(self):
        outcome, _ = scan("https://example.com/", {"https://example.com/": response(tls=TLS_OK)})
        f = finding(outcome, "hdr.csp")
        self.assertTrue(f.description and f.impact and f.remediation)
        self.assertIn("curl", f.reproduce)
        self.assertIn("https://example.com/", f.reproduce)
        self.assertIn("content-security-policy", f.reproduce)

    def test_header_names_are_case_insensitive(self):
        headers = [(k.lower(), v) for k, v in GOOD_HEADERS]
        outcome, _ = scan("https://example.com/", {"https://example.com/": response(headers=headers, tls=TLS_OK)})
        self.assertEqual(outcome.findings, [])

    def test_report_only_csp_does_not_count(self):
        headers = [h for h in GOOD_HEADERS if h[0] != "Content-Security-Policy"] + [("Content-Security-Policy-Report-Only", "default-src 'self'")]
        outcome, _ = scan("https://example.com/", {"https://example.com/": response(headers=headers, tls=TLS_OK)})
        self.assertIn("Report-Only", finding(outcome, "hdr.csp").evidence)

    def test_weak_csp_flagged_but_nonce_is_accepted(self):
        def with_csp(value):
            headers = [h for h in GOOD_HEADERS if h[0] != "Content-Security-Policy"] + [("Content-Security-Policy", value)]
            return scan("https://example.com/", {"https://example.com/": response(headers=headers, tls=TLS_OK)})[0]

        self.assertIn("hdr.csp_weak", ids(with_csp("default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'")))
        self.assertIn("hdr.csp_weak", ids(with_csp("script-src *; frame-ancestors 'none'")))
        self.assertIn("hdr.csp_weak", ids(with_csp("default-src 'unsafe-eval'; frame-ancestors 'none'")))
        self.assertNotIn("hdr.csp_weak", ids(with_csp("script-src 'self' 'nonce-abc123' 'unsafe-inline'; frame-ancestors 'none'")))

    def test_hsts_short_max_age_is_low(self):
        headers = [h for h in GOOD_HEADERS if h[0] != "Strict-Transport-Security"] + [("Strict-Transport-Security", "max-age=3600")]
        outcome, _ = scan("https://example.com/", {"https://example.com/": response(headers=headers, tls=TLS_OK)})
        self.assertEqual(finding(outcome, "hdr.hsts").severity, LOW)

    def test_hsts_not_evaluated_over_http(self):
        outcome, _ = scan("http://example.com/", {"http://example.com/": response(headers=GOOD_HEADERS)})
        self.assertEqual(record(outcome, "hdr.hsts").outcome, "skipped")
        self.assertNotIn("hdr.hsts", ids(outcome))

    def test_xfo_alternatives(self):
        base = [h for h in GOOD_HEADERS if h[0] != "Content-Security-Policy"] + [("Content-Security-Policy", "default-src 'self'")]
        out, _ = scan("https://example.com/", {"https://example.com/": response(headers=base, tls=TLS_OK)})
        self.assertIn("hdr.xfo", ids(out))
        out, _ = scan("https://example.com/", {"https://example.com/": response(headers=base + [("X-Frame-Options", "deny")], tls=TLS_OK)})
        self.assertNotIn("hdr.xfo", ids(out))
        out, _ = scan("https://example.com/", {"https://example.com/": response(headers=base + [("X-Frame-Options", "ALLOW-FROM https://a.example")], tls=TLS_OK)})
        self.assertEqual(finding(out, "hdr.xfo").severity, LOW)

    def test_leaky_referrer_policy(self):
        headers = [h for h in GOOD_HEADERS if h[0] != "Referrer-Policy"] + [("Referrer-Policy", "unsafe-url")]
        outcome, _ = scan("https://example.com/", {"https://example.com/": response(headers=headers, tls=TLS_OK)})
        self.assertIn("hdr.referrer", ids(outcome))

    def test_information_disclosure(self):
        headers = GOOD_HEADERS[:-1] + [("Server", "Apache/2.4.41 (Ubuntu)"), ("X-Powered-By", "PHP/8.1")]
        outcome, _ = scan("https://example.com/", {"https://example.com/": response(headers=headers, tls=TLS_OK)})
        subjects = {f.subject for f in outcome.findings if f.check_id == "info.disclosure"}
        self.assertEqual(subjects, {"server", "x-powered-by"})
        self.assertEqual(finding(outcome, "info.disclosure", "server").severity, INFO)


class CookieCheckTests(unittest.TestCase):
    def scan_with_cookies(self, *cookies, scheme="https"):
        headers = GOOD_HEADERS + [("Set-Cookie", c) for c in cookies]
        return scan(f"{scheme}://example.com/", {f"{scheme}://example.com/": response(headers=headers, tls=TLS_OK if scheme == "https" else None)})[0]

    def test_insecure_session_cookie(self):
        out = self.scan_with_cookies("sessionid=SECRETVALUE123; Path=/")
        self.assertEqual(finding(out, "cookie.secure", "sessionid").severity, HIGH)
        self.assertEqual(finding(out, "cookie.httponly", "sessionid").severity, MEDIUM)
        self.assertEqual(finding(out, "cookie.samesite", "sessionid").severity, LOW)

    def test_cookie_values_are_never_stored(self):
        out = self.scan_with_cookies("sessionid=SECRETVALUE123; Path=/")
        for f in out.findings:
            self.assertNotIn("SECRETVALUE123", f.evidence + f.title + f.reproduce)
        self.assertIn("value not stored", finding(out, "cookie.secure", "sessionid").evidence)

    def test_secure_cookie_has_no_findings(self):
        out = self.scan_with_cookies("sessionid=abc; Secure; HttpOnly; SameSite=Lax; Path=/")
        self.assertFalse([f for f in out.findings if f.check_id.startswith("cookie.")])
        self.assertEqual(record(out, "cookie.secure").outcome, "pass")

    def test_non_sensitive_cookie_gets_lower_severity(self):
        out = self.scan_with_cookies("theme=dark; SameSite=Lax")
        self.assertEqual(finding(out, "cookie.secure", "theme").severity, MEDIUM)
        self.assertEqual(finding(out, "cookie.httponly", "theme").severity, LOW)

    def test_csrf_cookie_is_not_treated_as_sensitive(self):
        out = self.scan_with_cookies("csrftoken=abc; Secure; SameSite=Lax")
        self.assertEqual(finding(out, "cookie.httponly", "csrftoken").severity, LOW)

    def test_samesite_none_requires_secure(self):
        out = self.scan_with_cookies("a=1; SameSite=None; HttpOnly")
        self.assertIn("cookie.samesite_none", ids(out))
        out = self.scan_with_cookies("a=1; SameSite=None; Secure; HttpOnly")
        self.assertNotIn("cookie.samesite_none", ids(out))

    def test_no_cookies_means_skipped_not_passed(self):
        out, _ = scan("https://example.com/", {"https://example.com/": response(headers=GOOD_HEADERS, tls=TLS_OK)})
        self.assertEqual(record(out, "cookie.secure").outcome, "skipped")

    def test_multiple_cookies_each_reported(self):
        out = self.scan_with_cookies("a=1; Path=/", "b=2; Path=/")
        self.assertEqual({f.subject for f in out.findings if f.check_id == "cookie.secure"}, {"a", "b"})

    def test_parse_set_cookie(self):
        parsed = parse_set_cookie("id=xyz; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure; SameSite=Strict")
        self.assertEqual(parsed["name"], "id")
        self.assertIn("secure", parsed["attrs"])
        self.assertEqual(parsed["attrs"]["samesite"], "Strict")
        self.assertIsNone(parse_set_cookie("garbage"))
        self.assertIsNone(parse_set_cookie("=nameless"))


class TransportAndTlsTests(unittest.TestCase):
    def test_plain_http_without_redirect(self):
        out, _ = scan("http://example.com/", {"http://example.com/": response(headers=GOOD_HEADERS)})
        f = finding(out, "https.used")
        self.assertEqual(f.severity, HIGH)
        self.assertEqual(f.title, "HTTP does not redirect to HTTPS")
        self.assertEqual(record(out, "tls.certificate").outcome, "skipped")

    def test_http_redirecting_to_https_passes(self):
        routes = {
            "http://example.com/": response(301, [("Location", "https://example.com/")]),
            "https://example.com/": response(headers=GOOD_HEADERS, tls=TLS_OK),
        }
        out, fetcher = scan("http://example.com/", routes)
        self.assertEqual(out.findings, [])
        self.assertEqual(len(out.hops), 2)
        self.assertEqual(out.final.url, "https://example.com/")
        self.assertEqual(record(out, "https.used").outcome, "pass")

    def test_relative_redirect_is_resolved(self):
        routes = {
            "https://example.com/": response(302, [("Location", "/home")]),
            "https://example.com/home": response(headers=GOOD_HEADERS, tls=TLS_OK),
        }
        out, _ = scan("https://example.com/", routes)
        self.assertEqual(out.final.url, "https://example.com/home")

    def test_https_to_http_downgrade(self):
        routes = {
            "https://example.com/": response(302, [("Location", "http://example.com/x")], tls=TLS_OK),
            "http://example.com/x": response(headers=GOOD_HEADERS),
        }
        out, _ = scan("https://example.com/", routes)
        self.assertIn("redirect.downgrade", ids(out))
        self.assertIn("https.used", ids(out))

    def test_certificate_failure_is_reported_and_scan_continues_unverified(self):
        routes = {"https://example.com/": [TlsVerificationError("Certificate verification failed: self signed certificate"),
                                           response(headers=GOOD_HEADERS, tls={"protocol": "TLSv1.3", "cipher": "X", "verified": False})]}
        out, fetcher = scan("https://example.com/", routes)
        self.assertEqual(finding(out, "tls.certificate").severity, HIGH)
        self.assertEqual([c[2] for c in fetcher.calls], [True, False])  # retry is unverified
        self.assertEqual(record(out, "tls.expiry").outcome, "skipped")
        self.assertTrue(any("unverified" in n for n in out.notes))

    def test_certificate_expiry_thresholds(self):
        def with_days(days):
            tls = dict(TLS_OK, days_remaining=days, not_after="2026-12-01T00:00:00+00:00")
            return scan("https://example.com/", {"https://example.com/": response(headers=GOOD_HEADERS, tls=tls)})[0]

        self.assertEqual(finding(with_days(10), "tls.expiry").severity, HIGH)
        self.assertEqual(finding(with_days(25), "tls.expiry").severity, MEDIUM)
        self.assertNotIn("tls.expiry", ids(with_days(31)))

    def test_old_tls_version_flagged(self):
        tls = dict(TLS_OK, protocol="TLSv1.1")
        out, _ = scan("https://example.com/", {"https://example.com/": response(headers=GOOD_HEADERS, tls=tls)})
        self.assertIn("tls.protocol", ids(out))


class RedirectSafetyTests(unittest.TestCase):
    def test_redirect_to_unauthorized_host_is_not_followed(self):
        routes = {"https://example.com/": response(302, [("Location", "https://evil.test/")], tls=TLS_OK)}
        out, fetcher = scan("https://example.com/", routes)
        self.assertEqual([c[0] for c in fetcher.calls], ["https://example.com/"])  # evil.test never contacted
        f = finding(out, "redirect.blocked")
        self.assertEqual(f.severity, INFO)
        self.assertIn("evil.test", f.evidence)

    def test_redirect_to_authorized_host_that_resolves_privately_is_blocked(self):
        def resolver(host, port):
            return ["10.0.0.9"] if host == "internal.example.com" else [PUBLIC]

        routes = {"https://example.com/": response(302, [("Location", "https://internal.example.com/admin")], tls=TLS_OK)}
        out, fetcher = scan("https://example.com/", routes, resolver=resolver)
        self.assertEqual(len(fetcher.calls), 1)
        self.assertIn("loopback or private", finding(out, "redirect.blocked").evidence)

    def test_redirect_to_metadata_ip_literal_is_blocked(self):
        rules = [TargetRule("example.com"), TargetRule("169.254.169.254", allow_lab=True)]
        routes = {"https://example.com/": response(302, [("Location", "http://169.254.169.254/latest/meta-data/")], tls=TLS_OK)}
        out, fetcher = scan("https://example.com/", routes, rules=rules, lab_mode=True)
        self.assertEqual(len(fetcher.calls), 1)
        self.assertIn("metadata", finding(out, "redirect.blocked").evidence)

    def test_redirect_to_other_scheme_is_ignored(self):
        routes = {"https://example.com/": response(302, [("Location", "file:///etc/passwd")], tls=TLS_OK)}
        out, fetcher = scan("https://example.com/", routes)
        self.assertEqual(len(fetcher.calls), 1)
        self.assertTrue(any("invalid URL" in n for n in out.notes))

    def test_redirect_to_disallowed_port_is_blocked(self):
        routes = {"https://example.com/": response(302, [("Location", "https://example.com:6379/")], tls=TLS_OK)}
        out, fetcher = scan("https://example.com/", routes)
        self.assertEqual(len(fetcher.calls), 1)
        self.assertIn("Port 6379", finding(out, "redirect.blocked").evidence)

    def test_redirect_limit(self):
        routes = {f"https://example.com/{i}": response(302, [("Location", f"/{i + 1}")], tls=TLS_OK) for i in range(10)}
        routes["https://example.com/"] = response(302, [("Location", "/1")], tls=TLS_OK)
        out, fetcher = scan("https://example.com/", routes, max_redirects=3)
        self.assertEqual(len(fetcher.calls), 4)  # the start URL plus three redirects
        self.assertIn("redirect.limit", ids(out))

    def test_redirect_loop_detected(self):
        routes = {"https://example.com/": response(302, [("Location", "/b")], tls=TLS_OK),
                  "https://example.com/b": response(302, [("Location", "/")], tls=TLS_OK)}
        out, fetcher = scan("https://example.com/", routes)
        self.assertIn("redirect.limit", ids(out))
        self.assertEqual(len(fetcher.calls), 2)


class InitialRequestSafetyTests(unittest.TestCase):
    def test_unauthorized_target_rejected_before_any_network_call(self):
        fetcher = FakeFetcher({})
        with self.assertRaises(DestinationRejected):
            run_scan("https://notallowed.test/", [TargetRule("example.com")], ScanConfig(), resolver=lambda h, p: [PUBLIC], fetcher=fetcher)
        self.assertEqual(fetcher.calls, [])

    def test_private_resolution_rejected_before_any_network_call(self):
        fetcher = FakeFetcher({})
        with self.assertRaises(DestinationRejected):
            run_scan("https://example.com/", [TargetRule("example.com")], ScanConfig(), resolver=lambda h, p: ["192.168.0.10"], fetcher=fetcher)
        self.assertEqual(fetcher.calls, [])

    def test_invalid_url_rejected(self):
        with self.assertRaises(InvalidUrl):
            run_scan("ftp://example.com/", [TargetRule("example.com")], ScanConfig(), fetcher=FakeFetcher({}))

    def test_fetcher_receives_the_validated_ip_not_the_hostname(self):
        out, fetcher = scan("https://example.com/", {"https://example.com/": response(headers=GOOD_HEADERS, tls=TLS_OK)})
        self.assertEqual(fetcher.calls[0][1], PUBLIC)

    def test_dns_is_resolved_once_per_hop(self):
        lookups = []

        def resolver(host, port):
            lookups.append(host)
            return [PUBLIC]

        routes = {"http://example.com/": response(301, [("Location", "https://example.com/")]),
                  "https://example.com/": response(headers=GOOD_HEADERS, tls=TLS_OK)}
        scan("http://example.com/", routes, resolver=resolver)
        self.assertEqual(lookups, ["example.com", "example.com"])

    def test_falls_back_to_next_validated_address_on_connect_failure(self):
        calls = []

        def fetcher(url, ip, **kw):
            calls.append(ip)
            if ip == "93.184.216.35":
                raise FetchError("The connection was refused.")
            return response(headers=GOOD_HEADERS, tls=TLS_OK)

        run_scan("https://example.com/", [TargetRule("example.com")], ScanConfig(),
                 resolver=lambda h, p: ["93.184.216.35", PUBLIC], fetcher=fetcher)
        self.assertEqual(calls, ["93.184.216.35", PUBLIC])

    def test_timeout_on_first_request_fails_cleanly(self):
        with self.assertRaisesRegex(ScanFailed, "timed out"):
            scan("https://example.com/", {"https://example.com/": FetchError("The connection timed out.")})

    def test_malformed_response_fails_cleanly(self):
        with self.assertRaisesRegex(ScanFailed, "malformed"):
            scan("https://example.com/", {"https://example.com/": FetchError("The server sent a malformed or oversized HTTP response.")})

    def test_failure_on_redirect_hop_is_a_note_not_a_crash(self):
        routes = {"https://example.com/": response(302, [("Location", "/next")], tls=TLS_OK),
                  "https://example.com/next": FetchError("The connection timed out.")}
        out, _ = scan("https://example.com/", routes)
        self.assertTrue(any("could not be fetched" in n for n in out.notes))
        self.assertEqual(len(out.hops), 1)

    def test_total_deadline_stops_following_redirects(self):
        ticks = iter([0, 0, 100, 100, 100, 100])
        routes = {"https://example.com/": response(302, [("Location", "/n")], tls=TLS_OK)}
        fetcher = FakeFetcher(routes)
        out = run_scan("https://example.com/", [TargetRule("example.com")], ScanConfig(total_deadline=30),
                       resolver=lambda h, p: [PUBLIC], fetcher=fetcher, clock=lambda: next(ticks))
        self.assertTrue(any("time limit" in n for n in out.notes))
        self.assertEqual(len(fetcher.calls), 1)

    def test_truncated_body_is_noted(self):
        r = response(headers=GOOD_HEADERS, tls=TLS_OK)
        r.truncated = True
        out, _ = scan("https://example.com/", {"https://example.com/": r})
        self.assertTrue(any("read limit" in n for n in out.notes))

    def test_results_are_sorted_by_severity(self):
        out, _ = scan("http://example.com/", {"http://example.com/": response()})
        severities = [f.severity for f in out.findings]
        self.assertEqual(severities, sorted(severities, reverse=True))


if __name__ == "__main__":
    unittest.main()
