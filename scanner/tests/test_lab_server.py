"""LAB integration tests: the real HTTP client against throwaway servers on 127.0.0.1.

These talk only to servers started by the test itself on the loopback interface. They
are skipped unless you opt in:

    SNAKEEYES_LAB_TESTS=1 python manage.py test scanner.tests.test_lab_server
"""

import http.server
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest

from scanner.engine import ScanConfig, ScanFailed, run_scan
from scanner.netguard import DestinationRejected, TargetRule
from scanner.urlnorm import normalize_url

LAB = unittest.skipUnless(os.environ.get("SNAKEEYES_LAB_TESTS") == "1", "set SNAKEEYES_LAB_TESTS=1 to run lab tests")


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep test output quiet
        pass

    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/final")
            self.end_headers()
        elif self.path == "/big":
            body = b"A" * 2_000_000
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                pass
        else:
            self.send_response(200)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Server", "LabServer/1.0")
            self.send_header("Set-Cookie", "sessionid=abc123; Path=/")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")


def start_server(tls_files=None):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    if tls_files:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*tls_files)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def raw_server(behaviour):
    """A bare TCP server whose behaviour(conn) function misbehaves on purpose."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(5)

    def loop():
        while True:
            try:
                conn, _ = sock.accept()
            except OSError:
                return
            threading.Thread(target=behaviour, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return sock


def lab_scan(port, path="/", scheme="http", host="127.0.0.1", **config):
    rules = [TargetRule(host, port=port, allow_lab=True)]
    cfg = ScanConfig(lab_mode=True, **config)
    return run_scan(f"{scheme}://{host}:{port}{path}", rules, cfg)


@LAB
class PlainHttpLabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = start_server()
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_real_scan_finds_expected_issues(self):
        out = lab_scan(self.port)
        found = {f.check_id for f in out.findings}
        self.assertIn("https.used", found)
        self.assertIn("hdr.csp", found)
        self.assertNotIn("hdr.xcto", found)  # the lab server does send nosniff
        self.assertIn("cookie.secure", found)
        self.assertTrue(any(f.subject == "server" for f in out.findings))
        self.assertEqual(out.final.status, 200)
        self.assertGreaterEqual(out.final.elapsed_ms, 0)

    def test_scan_is_reproducible(self):
        a = {(f.check_id, f.subject, f.severity) for f in lab_scan(self.port).findings}
        b = {(f.check_id, f.subject, f.severity) for f in lab_scan(self.port).findings}
        self.assertEqual(a, b)

    def test_redirect_is_followed_within_scope(self):
        out = lab_scan(self.port, "/redirect")
        self.assertEqual(len(out.hops), 2)
        self.assertTrue(out.final.url.endswith("/final"))

    def test_large_body_is_truncated_not_stored(self):
        out = lab_scan(self.port, "/big", max_bytes=10_000)
        self.assertTrue(out.final.truncated)
        self.assertLessEqual(out.final.body_bytes, 10_000)

    def test_loopback_is_refused_without_lab_mode(self):
        rules = [TargetRule("127.0.0.1", port=self.port, allow_lab=True)]
        with self.assertRaises(DestinationRejected):
            run_scan(f"http://127.0.0.1:{self.port}/", rules, ScanConfig(lab_mode=False))

    def test_loopback_is_refused_when_entry_is_not_lab_flagged(self):
        rules = [TargetRule("127.0.0.1", port=self.port, allow_lab=False)]
        with self.assertRaises(DestinationRejected):
            run_scan(f"http://127.0.0.1:{self.port}/", rules, ScanConfig(lab_mode=True))

    def test_connection_refused_is_reported(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            closed_port = s.getsockname()[1]
        with self.assertRaisesRegex(ScanFailed, "refused"):
            lab_scan(closed_port)


@LAB
class MisbehavingServerLabTests(unittest.TestCase):
    def test_malformed_response(self):
        def behaviour(conn):
            conn.recv(4096)
            conn.sendall(b"THIS IS NOT HTTP\r\n\r\n")
            conn.close()

        srv = raw_server(behaviour)
        self.addCleanup(srv.close)
        with self.assertRaisesRegex(ScanFailed, "malformed"):
            lab_scan(srv.getsockname()[1])

    def test_server_that_never_answers_times_out(self):
        held = []

        def behaviour(conn):
            held.append(conn)  # accept and stay silent
            conn.recv(4096)

        srv = raw_server(behaviour)
        self.addCleanup(srv.close)
        with self.assertRaisesRegex(ScanFailed, "timed out"):
            lab_scan(srv.getsockname()[1], timeout=0.6)

    def test_endless_headers_are_rejected(self):
        def behaviour(conn):
            conn.recv(4096)
            try:
                conn.sendall(b"HTTP/1.1 200 OK\r\n" + b"X-Junk: " + b"a" * 200_000 + b"\r\n\r\n")
            except OSError:
                pass
            conn.close()

        srv = raw_server(behaviour)
        self.addCleanup(srv.close)
        with self.assertRaisesRegex(ScanFailed, "malformed|oversized"):
            lab_scan(srv.getsockname()[1])


@LAB
@unittest.skipUnless(shutil.which("openssl"), "openssl command not available")
class TlsLabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cert, key = os.path.join(cls.tmp, "c.pem"), os.path.join(cls.tmp, "k.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
             "-days", "30", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
            check=True, capture_output=True,
        )
        cls.server = start_server((cert, key))
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_self_signed_certificate_is_reported_and_headers_still_read(self):
        out = lab_scan(self.port, scheme="https")
        found = {f.check_id for f in out.findings}
        self.assertIn("tls.certificate", found)
        self.assertIn("hdr.csp", found)  # headers were still collected over the unverified retry
        self.assertEqual(out.final.status, 200)
        self.assertIn(out.final.tls["protocol"], ("TLSv1.2", "TLSv1.3"))
        self.assertFalse(out.final.tls["verified"])


if __name__ == "__main__":
    unittest.main()
