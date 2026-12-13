"""Business logic around scans: authorization, rate limits, running and saving.

Scans run synchronously inside the request. That is deliberate: every scan is bounded
(per-request timeout, overall deadline, response-size and redirect limits), so a task
queue would add complexity without a benefit at this stage.
"""

from __future__ import annotations

import logging
from datetime import timedelta

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from audit import services as audit
from audit.models import AuditAction, AuditEvent

from . import engine
from .checks import parse_set_cookie
from .engine import ScanConfig, ScanFailed
from .models import AuthorizedTarget, Finding, Scan
from .netguard import DestinationRejected, match_rule
from .urlnorm import InvalidUrl, normalize_url

logger = logging.getLogger("snakeeyes.scanner")

STALE_RUNNING_AFTER = timedelta(minutes=5)


class ScanRejected(Exception):
    """The scan was refused before or while starting. The message is safe to show to users."""


def scan_config() -> ScanConfig:
    return ScanConfig(
        timeout=settings.SCANNER_TIMEOUT,
        total_deadline=settings.SCANNER_TOTAL_DEADLINE,
        max_bytes=settings.SCANNER_MAX_RESPONSE_BYTES,
        max_redirects=settings.SCANNER_MAX_REDIRECTS,
        lab_mode=settings.SCANNER_LAB_MODE,
    )


def active_rules():
    return [t.rule for t in AuthorizedTarget.objects.filter(is_active=True)]


def _reject(request, user, raw: str, reason: str) -> ScanRejected:
    audit.record(AuditAction.SCAN_REJECTED, request=request, actor=user, target=raw[:200], detail=reason)
    return ScanRejected(reason)


def _check_limits(user) -> None:
    since = timezone.now() - timedelta(hours=1)
    attempts = (
        Scan.objects.filter(requested_by=user, created_at__gte=since).count()
        + AuditEvent.objects.filter(actor=user, action=AuditAction.SCAN_REJECTED, timestamp__gte=since).count()
    )
    if attempts >= settings.SCANNER_RATE_LIMIT_PER_HOUR:
        raise ScanRejected(
            f"Rate limit reached: at most {settings.SCANNER_RATE_LIMIT_PER_HOUR} scan attempts per hour per user. Try again later."
        )
    running = Scan.objects.filter(status=Scan.Status.RUNNING, created_at__gte=timezone.now() - STALE_RUNNING_AFTER).count()
    if running >= settings.SCANNER_MAX_CONCURRENT:
        raise ScanRejected("The scanner is busy with other scans. Wait a moment and try again.")


def _safe_headers(final_hop) -> list[list[str]]:
    """Response headers worth keeping. Cookie VALUES are never stored."""
    kept = []
    for name, value in final_hop.headers:
        if name.lower() == "set-cookie":
            parsed = parse_set_cookie(value)
            kept.append(["set-cookie", parsed["shown"] if parsed else "[unparseable cookie not stored]"])
        else:
            kept.append([name, value[:300]])
    return kept[:60]


def run_authorized_scan(user, raw_url: str, request=None) -> Scan:
    """Validate, authorize, run and save one scan. Raises ScanRejected if refused."""
    try:
        parsed = normalize_url(raw_url)
    except InvalidUrl as exc:
        raise _reject(request, user, raw_url, str(exc)) from None

    rules = active_rules()
    rule = match_rule(parsed.host, rules)
    if rule is None:
        raise _reject(request, user, parsed.url, "The host is not on the authorized target list. Ask an administrator to add it first.")

    _check_limits(user)

    scan = Scan.objects.create(
        requested_by=user,
        requested_by_label=user.get_username(),
        target_id=rule.id,
        status=Scan.Status.RUNNING,
        requested_url=parsed.url,
        host=parsed.host,
        started_at=timezone.now(),
    )

    try:
        outcome = engine.run_scan(parsed.url, rules, scan_config())
    except (DestinationRejected, InvalidUrl) as exc:
        scan.delete()  # nothing was contacted, so there is no scan to keep
        raise _reject(request, user, parsed.url, str(exc)) from None
    except ScanFailed as exc:
        _finish_failed(scan, str(exc))
        audit.record(AuditAction.SCAN_RUN, request=request, actor=user, target=scan.host, detail=f"scan #{scan.pk} failed: {exc}")
        return scan
    except Exception:  # noqa: BLE001 - a bug must never leak internals to the user
        logger.exception("Unexpected error while scanning %s", parsed.url)
        _finish_failed(scan, "The scan failed unexpectedly. The error was logged.")
        audit.record(AuditAction.SCAN_RUN, request=request, actor=user, target=scan.host, detail=f"scan #{scan.pk} failed unexpectedly")
        return scan

    final = outcome.final
    with transaction.atomic():
        scan.status = Scan.Status.COMPLETED
        scan.finished_at = timezone.now()
        scan.final_url = final.url
        scan.http_status = final.status
        scan.response_time_ms = final.elapsed_ms
        scan.https_used = final.scheme == "https"
        scan.redirect_chain = [
            {"url": h.url, "status": h.status, "ip": h.ip, "elapsed_ms": h.elapsed_ms, "location": h.location[:300]}
            for h in outcome.hops
        ]
        scan.response_headers = _safe_headers(final)
        tls_hop = next((h for h in reversed(outcome.hops) if h.scheme == "https"), None)
        scan.tls_info = tls_hop.tls if tls_hop and tls_hop.tls else {}
        scan.checks = [{"id": c.id, "title": c.title, "outcome": c.outcome, "detail": c.detail} for c in outcome.checks]
        scan.notes = outcome.notes
        scan.save()
        Finding.objects.bulk_create(
            Finding(
                scan=scan,
                check_id=f.check_id,
                subject=f.subject,
                title=f.title,
                severity=f.severity,
                description=f.description,
                impact=f.impact,
                remediation=f.remediation,
                evidence=f.evidence,
                reproduce=f.reproduce,
            )
            for f in outcome.findings
        )

    audit.record(
        AuditAction.SCAN_RUN,
        request=request,
        actor=user,
        target=scan.host,
        detail=f"scan #{scan.pk} completed with {len(outcome.findings)} finding(s)",
    )
    return scan


def _finish_failed(scan: Scan, message: str) -> None:
    scan.status = Scan.Status.FAILED
    scan.error_message = message[:300]
    scan.finished_at = timezone.now()
    scan.save(update_fields=["status", "error_message", "finished_at"])
