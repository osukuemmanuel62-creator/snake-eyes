"""Unit tests: URL validation and normalisation (no Django, no network)."""

import unittest

from scanner.urlnorm import InvalidUrl, normalize_url


class NormalizeUrlTests(unittest.TestCase):
    def test_adds_https_and_lowercases_host(self):
        self.assertEqual(normalize_url("Example.COM").url, "https://example.com/")

    def test_drops_fragment_and_default_port(self):
        self.assertEqual(normalize_url("https://example.com:443/a?b=1#frag").url, "https://example.com/a?b=1")

    def test_keeps_non_default_port(self):
        parsed = normalize_url("http://example.com:8080/")
        self.assertEqual((parsed.port, parsed.url), (8080, "http://example.com:8080/"))

    def test_idna_host_is_converted_to_ascii(self):
        self.assertEqual(normalize_url("https://münchen.de/").host, "xn--mnchen-3ya.de")

    def test_ipv6_literal(self):
        parsed = normalize_url("https://[::1]:8443/")
        self.assertTrue(parsed.is_ip)
        self.assertEqual(parsed.url, "https://[::1]:8443/")

    def test_rejects_other_schemes(self):
        for raw in ("ftp://example.com", "file:///etc/passwd", "gopher://example.com", "javascript:alert(1)", "data:text/html,hi"):
            with self.subTest(raw=raw), self.assertRaises(InvalidUrl):
                normalize_url(raw)

    def test_rejects_credentials(self):
        with self.assertRaises(InvalidUrl):
            normalize_url("https://user:pass@example.com/")

    def test_rejects_whitespace_control_and_backslash(self):
        for raw in ("https://exa mple.com", "https://example.com/\x00", "https://example.com\\@evil.com", "https://example.com/\r\nX: y"):
            with self.subTest(raw=raw), self.assertRaises(InvalidUrl):
                normalize_url(raw)

    def test_rejects_numeric_host_shorthand(self):
        for raw in ("http://2130706433/", "http://127.1/", "http://0x7f.0.0.1/", "http://017700000001/"):
            with self.subTest(raw=raw), self.assertRaises(InvalidUrl):
                normalize_url(raw)

    def test_rejects_bad_ports_and_empty(self):
        for raw in ("http://example.com:0/", "http://example.com:70000/", "http://example.com:abc/", "", "   ", "//evil.com", "https://"):
            with self.subTest(raw=raw), self.assertRaises(InvalidUrl):
                normalize_url(raw)

    def test_rejects_overlong_url(self):
        with self.assertRaises(InvalidUrl):
            normalize_url("https://example.com/" + "a" * 2100)

    def test_rejects_invalid_hostname_characters(self):
        for raw in ("https://exa_mple.com/", "https://-bad.example.com/", "https://exa%6dple.com/"):
            with self.subTest(raw=raw), self.assertRaises(InvalidUrl):
                normalize_url(raw)

    def test_dotted_ipv4_is_normalised(self):
        self.assertTrue(normalize_url("http://127.0.0.1/").is_ip)


if __name__ == "__main__":
    unittest.main()
