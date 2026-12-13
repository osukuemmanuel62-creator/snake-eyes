#!/usr/bin/env python3
"""A tiny deliberately-weak web server for practising with Snake Eyes safely.

It listens ONLY on 127.0.0.1 (your own machine) and serves one static page.

    python scripts/lab_server.py                 # weak configuration  (port 8001)
    python scripts/lab_server.py --hardened      # adds the security headers/cookie flags
    python scripts/lab_server.py --port 9000

Standard library only. Stop it with Ctrl+C.
"""

from __future__ import annotations

import argparse
import http.server

PAGE = b"<!doctype html><title>Snake Eyes lab</title><h1>Snake Eyes lab target</h1><p>Safe to scan.</p>"


def make_handler(hardened: bool):
    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "LabServer/1.0" if not hardened else "lab"
        sys_version = ""

        def log_message(self, fmt, *args):
            print("lab-server:", fmt % args)

        def do_GET(self):
            if self.path == "/old":
                self.send_response(302)
                self.send_header("Location", "/")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(PAGE)))
            if hardened:
                self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
                self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
                self.send_header("Set-Cookie", "sessionid=lab-demo-value; Path=/; Secure; HttpOnly; SameSite=Lax")
            else:
                self.send_header("X-Powered-By", "LabFramework/2.1")
                self.send_header("Set-Cookie", "sessionid=lab-demo-value; Path=/")
            self.end_headers()
            self.wfile.write(PAGE)

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, default=8001)
    parser.add_argument("--hardened", action="store_true", help="send security headers and safe cookie flags")
    args = parser.parse_args()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(args.hardened))
    mode = "HARDENED" if args.hardened else "WEAK (deliberately)"
    print(f"Lab server [{mode}] on http://127.0.0.1:{args.port}/  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
