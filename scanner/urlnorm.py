"""URL validation and normalisation for the scanner (standard library only).

``normalize_url`` is the single entry point for every URL the scanner touches,
including redirect targets. It rejects anything that is not a plain http(s) URL
with a real host name or IP address, so later steps never see odd inputs such as
``file:`` URLs, embedded credentials, whitespace tricks or numeric-host tricks.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

MAX_URL_LENGTH = 2048
DEFAULT_PORTS = {"http": 80, "https": 443}
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class InvalidUrl(ValueError):
    """The submitted URL is not acceptable. The message is safe to show to users."""


@dataclass(frozen=True)
class ParsedUrl:
    scheme: str
    host: str  # lower-case ASCII host name, or a literal IP address without brackets
    port: int
    path: str  # always starts with "/"; includes the query string if any
    is_ip: bool

    @property
    def default_port(self) -> bool:
        return DEFAULT_PORTS[self.scheme] == self.port

    @property
    def netloc(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.default_port else f"{host}:{self.port}"

    @property
    def url(self) -> str:
        return f"{self.scheme}://{self.netloc}{self.path}"


def normalize_host(host: str) -> tuple[str, bool]:
    """Return (normalised host, is_ip). Raises InvalidUrl for anything dubious."""
    host = host.strip().rstrip(".").lower()
    if not host:
        raise InvalidUrl("The URL has no host name.")
    if "%" in host:
        raise InvalidUrl("Host names with '%' (including IPv6 zone IDs) are not accepted.")
    try:
        return ipaddress.ip_address(host).compressed, True
    except ValueError:
        pass
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise InvalidUrl("The host name is not valid.") from None
    if len(ascii_host) > 253:
        raise InvalidUrl("The host name is too long.")
    labels = ascii_host.split(".")
    if not all(_LABEL_RE.match(label) for label in labels):
        raise InvalidUrl("The host name contains invalid characters.")
    # Reject '2130706433', '127.1', '0x7f.1' and similar: a real top-level label is never all digits.
    if labels[-1].isdigit():
        raise InvalidUrl("Numeric host shorthand is not accepted. Use a full host name or a dotted IP address.")
    return ascii_host, False


def normalize_url(raw: str) -> ParsedUrl:
    if not isinstance(raw, str):
        raise InvalidUrl("Enter a URL.")
    raw = raw.strip()
    if not raw:
        raise InvalidUrl("Enter a URL.")
    if len(raw) > MAX_URL_LENGTH:
        raise InvalidUrl("The URL is too long.")
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in raw) or "\\" in raw:
        raise InvalidUrl("The URL contains spaces, control characters or backslashes.")
    if "://" not in raw:
        raw = "https://" + raw

    try:
        parts = urlsplit(raw)
        scheme = parts.scheme.lower()
        if scheme not in DEFAULT_PORTS:
            raise InvalidUrl("Only http:// and https:// URLs can be scanned.")
        if "@" in parts.netloc:
            raise InvalidUrl("URLs with embedded credentials (user:password@) are not accepted.")
        hostname = parts.hostname
        port = parts.port if parts.port is not None else DEFAULT_PORTS[scheme]
    except InvalidUrl:
        raise
    except ValueError:
        raise InvalidUrl("The URL is not valid.") from None

    if not hostname:
        raise InvalidUrl("The URL has no host name.")
    if not 1 <= port <= 65535:
        raise InvalidUrl("The port must be between 1 and 65535.")
    host, is_ip = normalize_host(hostname)

    path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
    if not path.startswith("/"):
        path = "/" + path
    if parts.query:
        path += "?" + quote(parts.query, safe="=&%+/?:@!$'()*,;-._~")
    return ParsedUrl(scheme=scheme, host=host, port=port, path=path, is_ip=is_ip)
