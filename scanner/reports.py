"""Build downloadable report data from a saved scan (real data only)."""

from __future__ import annotations

import json

from django.conf import settings
from django.utils import timezone

from .checks import NOT_TESTED, SEVERITY_NAMES


def build_report(scan) -> dict:
    findings = list(scan.findings.all())
    return {
        "generator": f"{settings.APP_NAME} {settings.APP_VERSION}",
        "generated_at": timezone.now().isoformat(),
        "scan": {
            "id": scan.pk,
            "status": scan.status,
            "requested_by": scan.requested_by_label,
            "requested_url": scan.requested_url,
            "final_url": scan.final_url,
            "host": scan.host,
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
            "http_status": scan.http_status,
            "response_time_ms": scan.response_time_ms,
            "https_used": scan.https_used,
            "error": scan.error_message,
        },
        "summary": scan.severity_counts,
        "findings": [
            {
                "severity": SEVERITY_NAMES[f.severity],
                "check_id": f.check_id,
                "subject": f.subject,
                "title": f.title,
                "description": f.description,
                "impact": f.impact,
                "remediation": f.remediation,
                "evidence": f.evidence,
                "reproduce": f.reproduce,
            }
            for f in findings
        ],
        "checks_performed": scan.checks,
        "redirect_chain": scan.redirect_chain,
        "response_headers": scan.response_headers,
        "tls": scan.tls_info,
        "notes": scan.notes,
        "not_tested": NOT_TESTED,
    }


def report_json(scan) -> str:
    return json.dumps(build_report(scan), indent=2, ensure_ascii=False)
