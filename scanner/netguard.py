"""SSRF protection: decide whether the scanner may connect to a destination.

Rules, in plain language:

1. The host must match an *authorized target* entry (exact name, ``*.wildcard`` or
   exact IP). Nothing else may be contacted.
2. Only ports 80 and 443 are allowed, plus the one extra port an entry may declare.
3. Every IP address the host resolves to is checked, not just the first. If any
   answer is unsafe the whole destination is refused (this defeats DNS answers that
   mix public and internal addresses).
4. Public (globally routable) addresses are allowed. Loopback and private ranges are
   allowed only when BOTH the global ``SCANNER_LAB_MODE`` setting is on AND the
   matching entry is flagged as a lab target. Cloud-metadata, link-local,
   multicast, unspecified, carrier-grade-NAT and other reserved ranges are NEVER allowed.
5. The caller connects to the validated IP address itself ("pinning"), so DNS cannot
   change between the check and the connection (DNS rebinding). The same validation
   is repeated for every redirect hop.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from typing import Callable, Sequence

from .urlnorm import ParsedUrl

ALLOWED_PORTS = (80, 443)

# Addresses that expose cloud instance metadata or credentials. Blocked even in lab mode.
METADATA_IPS = {
    ipaddress.ip_address(a)
    for a in (
        "169.254.169.254",  # AWS, Azure, GCP, DigitalOcean, OpenStack...
        "169.254.170.2",  # AWS ECS task metadata
        "100.100.100.200",  # Alibaba Cloud
        "192.0.0.192",  # Oracle Cloud (legacy)
        "fd00:ec2::254",  # AWS IPv6 metadata
    )
}

# The only non-public ranges lab mode may ever unlock.
LAB_NETWORKS = [
    ipaddress.ip_network(n)
    for n in ("127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
]


class DestinationRejected(Exception):
    """The destination may not be scanned. The message is safe to show to users."""


@dataclass(frozen=True)
class TargetRule:
    """One authorized-target allowlist entry (a plain value object, no database)."""

    pattern: str
    port: int | None = None
    allow_lab: bool = False
    id: int | None = None


@dataclass(frozen=True)
class Destination:
    rule: TargetRule
    ips: tuple[str, ...]
    lab: bool


def match_rule(host: str, rules: Sequence[TargetRule]) -> TargetRule | None:
    """Find the allowlist entry for ``host`` (already normalised, lower-case)."""
    for rule in rules:
        pattern = rule.pattern
        if pattern.startswith("*."):
            suffix = pattern[1:]  # ".example.com"
            if host.endswith(suffix) and len(host) > len(suffix):
                return rule
        elif host == pattern:
            return rule
    return None


def ip_verdict(ip: str | ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_lab: bool) -> tuple[bool, str]:
    """Return (allowed, reason) for one IP address."""
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped  # ::ffff:127.0.0.1 must be judged as 127.0.0.1
    if addr in METADATA_IPS:
        return False, "a cloud metadata address"
    if addr.is_unspecified:
        return False, "an unspecified address"
    if addr.is_multicast:
        return False, "a multicast address"
    if addr.is_link_local:
        return False, "a link-local address"
    if any(addr in net for net in LAB_NETWORKS if net.version == addr.version):
        if allow_lab:
            return True, "lab address permitted"
        return False, "a loopback or private address"
    if addr.is_global:
        return True, "public address"
    return False, "a reserved or non-public address"


def resolve_host(host: str, port: int) -> list[str]:
    """Resolve ``host`` to every IP address it currently points to."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        raise DestinationRejected("The host name could not be resolved.") from None
    seen: list[str] = []
    for info in infos:
        ip = info[4][0].split("%", 1)[0]
        if ip not in seen:
            seen.append(ip)
    return seen


def validate_destination(
    url: ParsedUrl,
    rules: Sequence[TargetRule],
    *,
    lab_mode: bool,
    resolver: Callable[[str, int], list[str]] | None = None,
) -> Destination:
    """Authorize one hop (initial URL or redirect target) or raise DestinationRejected."""
    rule = match_rule(url.host, rules)
    if rule is None:
        raise DestinationRejected("The host is not on the authorized target list.")

    allowed_ports = set(ALLOWED_PORTS)
    if rule.port:
        allowed_ports.add(rule.port)
    if url.port not in allowed_ports:
        raise DestinationRejected(f"Port {url.port} is not permitted for this target.")

    lab = bool(lab_mode and rule.allow_lab)
    if url.is_ip:
        ips = [url.host]
    else:
        ips = (resolver or resolve_host)(url.host, url.port)
    if not ips:
        raise DestinationRejected("The host name did not resolve to any address.")

    for ip in ips:
        allowed, reason = ip_verdict(ip, allow_lab=lab)
        if not allowed:
            raise DestinationRejected(f"The host resolves to {reason}, which is blocked.")
    return Destination(rule=rule, ips=tuple(ips), lab=lab)
