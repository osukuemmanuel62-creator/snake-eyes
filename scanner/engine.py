"""The scan engine. Pure Python (no Django, no database) so it can be tested alone.

Flow for one scan:

    normalise URL -> authorize hop -> resolve + validate every IP -> connect to the
    validated IP -> read headers -> if redirect: validate the NEXT hop the same way
    -> ... -> run all checks on what was collected.

The engine never follows a redirect that has not passed the same authorization and
network-safety validation as the first URL.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable, Sequence
from urllib.parse import urljoin

from . import http_client, netguard
from .checks import AnalysisContext, CheckRecord, FindingData, HopRecord, analyze
from .netguard import DestinationRejected, TargetRule
from .urlnorm import InvalidUrl, ParsedUrl, normalize_url

REDIRECT_STATUSES = (301, 302, 303, 307, 308)


class ScanFailed(Exception):
    """The first request failed, so there is nothing to analyse. Message is user-safe."""


@dataclass(frozen=True)
class ScanConfig:
    timeout: float = 10.0  # per request
    total_deadline: float = 30.0  # whole scan
    max_bytes: int = 262144  # body bytes read and discarded per response
    max_redirects: int = 5
    lab_mode: bool = False


@dataclass
class ScanOutcome:
    start_url: str
    hops: list[HopRecord] = field(default_factory=list)
    checks: list[CheckRecord] = field(default_factory=list)
    findings: list[FindingData] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def final(self) -> HopRecord:
        return self.hops[-1]


def _hop_from(parsed: ParsedUrl, ip: str, result: http_client.HttpResult) -> HopRecord:
    location = ""
    for key, value in result.headers:
        if key.lower() == "location":
            location = value
            break
    return HopRecord(
        url=parsed.url,
        scheme=parsed.scheme,
        host=parsed.host,
        port=parsed.port,
        status=result.status,
        reason=result.reason,
        ip=ip,
        elapsed_ms=result.elapsed_ms,
        headers=result.headers,
        location=location,
        tls=result.tls,
        body_bytes=result.body_bytes,
        truncated=result.truncated,
    )


def run_scan(
    start_url: str,
    rules: Sequence[TargetRule],
    config: ScanConfig,
    *,
    resolver: Callable[[str, int], list[str]] | None = None,
    fetcher: Callable[..., http_client.HttpResult] | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> ScanOutcome:
    """Scan ``start_url``.

    Raises InvalidUrl or DestinationRejected when the *initial* URL is not acceptable,
    and ScanFailed when the first request cannot be completed. Problems on later
    redirect hops are recorded as notes/findings instead.
    """
    fetch = fetcher or http_client.fetch_once
    start = normalize_url(start_url)
    deadline = clock() + config.total_deadline

    outcome = ScanOutcome(start_url=start.url)
    ctx = AnalysisContext(start_url=start.url, hops=outcome.hops)
    seen = {start.url}
    current = start
    pending_redirect = False

    for hop_number in range(config.max_redirects + 1):
        # 1. Authorize and validate this hop (every hop, not just the first).
        try:
            dest = netguard.validate_destination(current, rules, lab_mode=config.lab_mode, resolver=resolver)
        except DestinationRejected as exc:
            if hop_number == 0:
                raise
            ctx.blocked_redirect = (current.url, str(exc))
            break

        remaining = deadline - clock()
        if remaining <= 0:
            outcome.notes.append("The overall scan time limit was reached before all redirects were followed.")
            break
        timeout = min(config.timeout, remaining)

        # 2. Fetch from a validated IP only (pinned: no second DNS lookup).
        result, ip = None, ""
        last_error: Exception | None = None
        for candidate in dest.ips:
            try:
                try:
                    result = fetch(current, candidate, timeout=timeout, max_bytes=config.max_bytes, verify_tls=True)
                except http_client.TlsVerificationError as tls_exc:
                    if ctx.tls_verify_error is None:
                        ctx.tls_verify_error = str(tls_exc)
                        outcome.notes.append(
                            "TLS verification failed, so response headers were read over an unverified connection."
                        )
                    result = fetch(current, candidate, timeout=timeout, max_bytes=config.max_bytes, verify_tls=False)
                ip = candidate
                break
            except http_client.FetchError as exc:
                last_error = exc
        if result is None:
            message = str(last_error) if last_error else "The request failed."
            if hop_number == 0:
                raise ScanFailed(message)
            outcome.notes.append(f"A redirect target could not be fetched: {message}")
            break

        hop = _hop_from(current, ip, result)
        outcome.hops.append(hop)
        if result.truncated:
            outcome.notes.append(f"The response body from {current.url} was larger than the read limit and was cut off.")

        # 3. Decide whether to follow a redirect.
        if hop.status in REDIRECT_STATUSES and hop.location:
            try:
                nxt = normalize_url(urljoin(current.url, hop.location))
            except InvalidUrl as exc:
                outcome.notes.append(f"A redirect to an invalid URL was ignored ({exc}).")
                break
            if nxt.url in seen:
                ctx.redirect_loop = True
                break
            if current.scheme == "https" and nxt.scheme == "http" and ctx.downgrade is None:
                ctx.downgrade = (current.url, nxt.url)
            if hop_number == config.max_redirects:
                pending_redirect = True
                break
            seen.add(nxt.url)
            current = nxt
            continue
        break

    if pending_redirect:
        ctx.redirect_limit = config.max_redirects

    if not outcome.hops:  # defensive: should be unreachable
        raise ScanFailed("No response was received.")

    outcome.checks, outcome.findings = analyze(ctx)
    return outcome
