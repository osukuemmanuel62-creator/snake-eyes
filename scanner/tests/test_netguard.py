"""Unit tests: SSRF guard, allowlist matching, DNS validation (no Django, no network)."""

import unittest

from scanner.netguard import (
    DestinationRejected,
    TargetRule,
    ip_verdict,
    match_rule,
    validate_destination,
)
from scanner.urlnorm import normalize_url

PUBLIC = "93.184.216.34"


class IpVerdictTests(unittest.TestCase):
    def test_public_addresses_allowed(self):
        for ip in (PUBLIC, "8.8.8.8", "2606:4700::1111"):
            self.assertTrue(ip_verdict(ip, allow_lab=False)[0], ip)

    def test_loopback_and_private_blocked_by_default(self):
        for ip in ("127.0.0.1", "127.255.255.254", "::1", "10.0.0.5", "172.16.5.4", "192.168.1.1", "fd12::1"):
            self.assertFalse(ip_verdict(ip, allow_lab=False)[0], ip)

    def test_lab_mode_unlocks_only_loopback_and_private(self):
        for ip in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "::1"):
            self.assertTrue(ip_verdict(ip, allow_lab=True)[0], ip)

    def test_always_blocked_even_in_lab_mode(self):
        for ip in (
            "169.254.169.254",  # cloud metadata
            "169.254.170.2",
            "100.100.100.200",
            "fd00:ec2::254",
            "169.254.10.10",  # link-local
            "fe80::1",
            "0.0.0.0",
            "224.0.0.1",  # multicast
            "100.64.0.1",  # carrier-grade NAT
            "240.0.0.1",  # reserved
            "192.0.2.1",  # documentation range
        ):
            self.assertFalse(ip_verdict(ip, allow_lab=True)[0], ip)

    def test_ipv4_mapped_ipv6_is_judged_as_ipv4(self):
        self.assertFalse(ip_verdict("::ffff:127.0.0.1", allow_lab=False)[0])
        self.assertFalse(ip_verdict("::ffff:169.254.169.254", allow_lab=True)[0])
        self.assertTrue(ip_verdict("::ffff:8.8.8.8", allow_lab=False)[0])


class MatchRuleTests(unittest.TestCase):
    rules = [TargetRule("example.com"), TargetRule("*.lab.example.org"), TargetRule("203.0.113.7")]

    def test_exact_match(self):
        self.assertIsNotNone(match_rule("example.com", self.rules))

    def test_exact_does_not_match_subdomain(self):
        self.assertIsNone(match_rule("www.example.com", self.rules))

    def test_wildcard_matches_subdomains_not_apex(self):
        self.assertIsNotNone(match_rule("a.lab.example.org", self.rules))
        self.assertIsNotNone(match_rule("x.y.lab.example.org", self.rules))
        self.assertIsNone(match_rule("lab.example.org", self.rules))

    def test_no_suffix_confusion(self):
        self.assertIsNone(match_rule("evilexample.com", self.rules))
        self.assertIsNone(match_rule("example.com.evil.net", self.rules))
        self.assertIsNone(match_rule("a.notlab.example.org", self.rules))

    def test_ip_literal_exact(self):
        self.assertIsNotNone(match_rule("203.0.113.7", self.rules))
        self.assertIsNone(match_rule("203.0.113.8", self.rules))


class ValidateDestinationTests(unittest.TestCase):
    def check(self, url, rules, resolver, lab_mode=False):
        return validate_destination(normalize_url(url), rules, lab_mode=lab_mode, resolver=resolver)

    def test_unlisted_host_rejected_without_dns_lookup(self):
        def resolver(host, port):
            raise AssertionError("DNS must not be queried for unauthorized hosts")

        with self.assertRaisesRegex(DestinationRejected, "authorized target list"):
            self.check("https://other.example.net/", [TargetRule("example.com")], resolver)

    def test_authorized_public_host_allowed(self):
        dest = self.check("https://example.com/", [TargetRule("example.com")], lambda h, p: [PUBLIC])
        self.assertEqual(dest.ips, (PUBLIC,))

    def test_host_resolving_to_private_blocked(self):
        with self.assertRaisesRegex(DestinationRejected, "loopback or private"):
            self.check("https://example.com/", [TargetRule("example.com")], lambda h, p: ["10.1.2.3"])

    def test_dns_rebinding_mixed_answers_blocked(self):
        with self.assertRaises(DestinationRejected):
            self.check("https://example.com/", [TargetRule("example.com")], lambda h, p: [PUBLIC, "127.0.0.1"])

    def test_metadata_ip_blocked_even_for_lab_target(self):
        rules = [TargetRule("lab.test", allow_lab=True)]
        with self.assertRaisesRegex(DestinationRejected, "metadata"):
            self.check("http://lab.test/", rules, lambda h, p: ["169.254.169.254"], lab_mode=True)

    def test_literal_metadata_ip_blocked_even_if_allowlisted(self):
        rules = [TargetRule("169.254.169.254", allow_lab=True)]
        with self.assertRaises(DestinationRejected):
            self.check("http://169.254.169.254/latest/meta-data/", rules, None, lab_mode=True)

    def test_lab_target_needs_both_global_mode_and_entry_flag(self):
        resolver = lambda h, p: ["127.0.0.1"]  # noqa: E731
        flagged = [TargetRule("lab.test", allow_lab=True)]
        unflagged = [TargetRule("lab.test", allow_lab=False)]
        with self.assertRaises(DestinationRejected):
            self.check("http://lab.test/", flagged, resolver, lab_mode=False)  # global switch off
        with self.assertRaises(DestinationRejected):
            self.check("http://lab.test/", unflagged, resolver, lab_mode=True)  # entry not flagged
        self.assertTrue(self.check("http://lab.test/", flagged, resolver, lab_mode=True).lab)

    def test_ip_literal_loopback_needs_lab(self):
        rules = [TargetRule("127.0.0.1", allow_lab=True)]
        with self.assertRaises(DestinationRejected):
            self.check("http://127.0.0.1/", rules, None, lab_mode=False)
        self.assertEqual(self.check("http://127.0.0.1/", rules, None, lab_mode=True).ips, ("127.0.0.1",))

    def test_port_restrictions(self):
        rules = [TargetRule("example.com"), TargetRule("lab.test", port=8000, allow_lab=True)]
        resolver = lambda h, p: [PUBLIC]  # noqa: E731
        with self.assertRaisesRegex(DestinationRejected, "Port 22"):
            self.check("http://example.com:22/", rules, resolver)
        with self.assertRaisesRegex(DestinationRejected, "Port 8000"):
            self.check("http://example.com:8000/", rules, resolver)
        self.assertTrue(self.check("http://lab.test:8000/", rules, lambda h, p: ["127.0.0.1"], lab_mode=True))
        with self.assertRaises(DestinationRejected):
            self.check("http://lab.test:9000/", rules, lambda h, p: ["127.0.0.1"], lab_mode=True)

    def test_empty_dns_answer_rejected(self):
        with self.assertRaises(DestinationRejected):
            self.check("https://example.com/", [TargetRule("example.com")], lambda h, p: [])

    def test_dns_failure_is_rejected(self):
        def resolver(host, port):
            raise DestinationRejected("The host name could not be resolved.")

        with self.assertRaisesRegex(DestinationRejected, "could not be resolved"):
            self.check("https://example.com/", [TargetRule("example.com")], resolver)


if __name__ == "__main__":
    unittest.main()
