"""Minimal, safe HTTP(S) client for the scanner (standard library only).

Safety properties:

* Connects to a caller-supplied, already-validated IP address ("pinning"). The host
  name is used only for the ``Host`` header, TLS SNI and certificate verification, so
  a second DNS lookup can never redirect the connection somewhere else.
* Never follows redirects itself: the engine validates each hop first.
* Sends ``Accept-Encoding: identity`` (no decompression bombs), reads at most
  ``max_bytes`` of the body and discards it, and applies a socket timeout.
* Certificate verification is ON. A verification failure raises
  ``TlsVerificationError`` so the engine can report it; the engine may then ask for
  one unverified retry purely to read headers.
"""

from __future__ import annotations

import http.client
import socket
import ssl
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .urlnorm import ParsedUrl

USER_AGENT = "SnakeEyes-Scanner/0.2 (authorized security assessment)"


class FetchError(Exception):
    """A network or protocol failure. The message is safe to show to users."""


class TlsVerificationError(FetchError):
    """The server's TLS certificate could not be verified."""


@dataclass
class HttpResult:
    status: int
    reason: str
    headers: list[tuple[str, str]]
    elapsed_ms: int
    peer_ip: str
    body_bytes: int = 0
    truncated: bool = False
    tls: dict | None = None
    extra: dict = field(default_factory=dict)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, ip: str, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, ip: str, timeout: float, context: ssl.SSLContext):
        super().__init__(host, port, timeout=timeout, context=context)
        self._pinned_ip = ip

    def connect(self) -> None:
        raw = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


def _name(rdns) -> str:
    for rdn in rdns or ():
        for key, value in rdn:
            if key == "commonName":
                return value
    return ""


def _tls_info(sock, verified: bool) -> dict:
    info: dict = {"protocol": sock.version(), "cipher": (sock.cipher() or ("",))[0], "verified": verified}
    cert = sock.getpeercert() if verified else None
    if cert:
        info["subject"] = _name(cert.get("subject"))
        info["issuer"] = _name(cert.get("issuer"))
        info["san"] = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:10]
        not_after = cert.get("notAfter")
        if not_after:
            expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=timezone.utc)
            info["not_after"] = expires.isoformat()
            info["days_remaining"] = (expires - datetime.now(timezone.utc)).days
    return info


def fetch_once(
    url: ParsedUrl,
    ip: str,
    *,
    timeout: float = 10.0,
    max_bytes: int = 262144,
    verify_tls: bool = True,
) -> HttpResult:
    """Send one GET request to ``ip`` and return the response metadata."""
    started = time.monotonic()
    conn: http.client.HTTPConnection | None = None
    try:
        if url.scheme == "https":
            ctx = ssl.create_default_context()
            if not verify_tls:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            conn = _PinnedHTTPSConnection(url.host, url.port, ip, timeout, ctx)
        else:
            conn = _PinnedHTTPConnection(url.host, url.port, ip, timeout)

        conn.request(
            "GET",
            url.path,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                "Accept-Encoding": "identity",
                "Connection": "close",
            },
        )
        # The TLS handshake is complete once the request has been sent. Read the connection
        # details now: http.client drops its socket reference inside getresponse() for
        # non-persistent connections.
        sock = conn.sock
        tls = _tls_info(sock, verified=verify_tls) if (url.scheme == "https" and sock is not None) else None
        peer = sock.getpeername()[0] if sock is not None else ip

        response = conn.getresponse()
        elapsed_ms = int((time.monotonic() - started) * 1000)
        headers = [(k, v) for k, v in response.getheaders()]

        body_bytes, truncated = 0, False
        while True:
            chunk = response.read(min(8192, max_bytes - body_bytes + 1))
            if not chunk:
                break
            body_bytes += len(chunk)
            if body_bytes > max_bytes:
                truncated = True
                body_bytes = max_bytes
                break

        return HttpResult(
            status=response.status,
            reason=str(response.reason)[:100],
            headers=headers,
            elapsed_ms=elapsed_ms,
            peer_ip=peer,
            body_bytes=body_bytes,
            truncated=truncated,
            tls=tls,
        )
    except ssl.SSLCertVerificationError as exc:
        raise TlsVerificationError(f"Certificate verification failed: {exc.verify_message}") from None
    except ssl.SSLError as exc:
        raise FetchError(f"TLS handshake failed ({exc.reason or 'unknown reason'}).") from None
    except (socket.timeout, TimeoutError):
        raise FetchError("The connection timed out.") from None
    except ConnectionRefusedError:
        raise FetchError("The connection was refused.") from None
    except (http.client.HTTPException, ValueError):
        raise FetchError("The server sent a malformed or oversized HTTP response.") from None
    except OSError:
        raise FetchError("The connection failed.") from None
    finally:
        if conn is not None:
            conn.close()
