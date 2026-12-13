"""Build report data from saved records. Every value comes from the database; nothing is simulated.

Output contains only JSON-native values (strings, numbers, booleans, lists, dicts), so it can be
hashed and stored exactly.
"""

from __future__ import annotations

from datetime import datetime, time, timedelta, timezone as dt_timezone

from django.conf import settings
from django.db.models import Count, Exists, OuterRef
from django.utils import timezone

from audit.models import AuditAction, AuditEvent
from cases.models import CaseRemediation, InvestigationCase
from forensics import services as forensic_services
from forensics.models import EvidenceItem
from network_analysis.models import NetworkFinding, NetworkImport, NmapHost
from network_analysis.rules import SERVICE_RULES
from scanner.models import Finding, Scan, Severity

DISCLAIMER = (
    "This report is a snapshot of data saved in Snake Eyes at the time it was generated. It reports only what was recorded: "
    "scan results cover the listed checks, network rules flag kinds of exposure rather than specific vulnerabilities, and "
    "evidence timestamps can be altered by acquisition or upload. The SHA-256 of the snapshot lets you detect later changes to it."
)
MAX_ROWS = 5000


def iso(value) -> str | None:
    return value.isoformat() if value is not None else None


def _meta(kind: str, title: str) -> dict:
    return {"kind": kind, "title": title, "generator": f"{settings.APP_NAME} {settings.APP_VERSION}",
            "generated_at": timezone.now().isoformat(), "disclaimer": DISCLAIMER}


def _severity_counts(qs) -> dict:
    counts = {label: 0 for _v, label in reversed(Severity.choices)}
    for row in qs.values("severity").annotate(n=Count("id")):
        counts[Severity(row["severity"]).label] += row["n"]
    return counts


def _evidence_row(item: EvidenceItem) -> dict:
    chain_ok, _bad, events = forensic_services.chain_status(item)
    return {
        "evidence_id": item.evidence_id, "filename": item.original_filename, "size_bytes": item.size, "sha256": item.sha256, "md5": item.md5,
        "detected_type": item.detected_label, "extension_mismatch": item.extension_mismatch, "risk_level": item.risk_level,
        "integrity_status": item.get_integrity_status_display(), "last_verified_at": iso(item.last_verified_at),
        "uploaded_at": iso(item.uploaded_at), "uploaded_by": item.uploaded_by_label, "custody_events": events, "custody_chain_intact": chain_ok,
    }


# ---- case report ---------------------------------------------------------------------------
def build_case_report(case: InvestigationCase) -> dict:
    data = _meta("case", f"Case report: {case.case_id} {case.title}")
    scans = []
    for scan in case.scans.all().order_by("id"):
        findings = scan.findings.all()
        scans.append({
            "id": scan.pk, "host": scan.host, "status": scan.status, "scanned_at": iso(scan.created_at), "http_status": scan.http_status,
            "final_url": scan.final_url, "severity_counts": _severity_counts(findings),
            "findings": [{"severity": f.get_severity_display(), "title": f.title, "check": f.check_id, "subject": f.subject,
                          "remediation": f.remediation} for f in findings.order_by("-severity", "check_id")[:200]],
        })
    imports = []
    for imp in case.network_imports.all().order_by("id"):
        findings = imp.findings.all()
        imports.append({
            "id": imp.import_id, "kind": imp.get_kind_display(), "file": imp.original_filename, "sha256": imp.sha256, "imported_at": iso(imp.created_at),
            "partial": imp.truncated, "severity_counts": _severity_counts(findings),
            "findings": [{"severity": f.get_severity_display(), "title": f.title, "subject": f.subject, "recommendation": f.recommendation}
                         for f in findings.order_by("-severity", "rule_id")[:200]],
        })
    related_counts = {label: 0 for _v, label in reversed(Severity.choices)}
    for entry in scans + imports:
        for label, n in entry["severity_counts"].items():
            related_counts[label] += n

    data["case"] = {
        "id": case.case_id, "title": case.title, "description": case.description, "status": case.get_status_display(),
        "priority": case.get_priority_display(), "assigned_to": case.assigned_to.get_username() if case.assigned_to else None,
        "created_by": case.created_by_label, "created_at": iso(case.created_at), "updated_at": iso(case.updated_at),
        "closed_at": iso(case.closed_at), "resolution": case.resolution,
    }
    data["scans"] = scans
    data["network_imports"] = imports
    data["evidence"] = [_evidence_row(e) for e in case.evidence_items.all().order_by("id")]
    data["related_finding_counts"] = related_counts
    data["case_findings"] = [{"title": f.title, "severity": f.get_severity_display(), "status": f.get_status_display(),
                              "description": f.description, "recorded_by": f.created_by_label, "recorded_at": iso(f.created_at)}
                             for f in case.case_findings.all()]
    data["remediation"] = [{"recommendation": r.title, "details": r.details, "status": r.get_status_display(),
                            "owner": r.owner.get_username() if r.owner else None, "due_date": iso(r.due_date), "overdue": r.is_overdue,
                            "for_finding": r.finding.title if r.finding else None}
                           for r in case.remediations.select_related("owner", "finding")]
    data["notes"] = [{"author": n.author_label, "created_at": iso(n.created_at), "body": n.body} for n in case.notes.all()]
    data["timeline"] = [{"timestamp": iso(e.timestamp), "actor": e.actor_label, "event": e.get_kind_display(), "detail": e.detail}
                        for e in case.events.all()]
    return data


# ---- security posture summary --------------------------------------------------------------------
def build_posture_report() -> dict:
    data = _meta("posture", "Security posture summary")

    completed = Scan.objects.filter(status=Scan.Status.COMPLETED)
    latest = completed.annotate(
        newer=Exists(Scan.objects.filter(host=OuterRef("host"), status=Scan.Status.COMPLETED, id__gt=OuterRef("id")))
    ).filter(newer=False)
    targets = []
    for scan in latest.order_by("host")[:MAX_ROWS]:
        findings = scan.findings.all()
        targets.append({
            "host": scan.host, "scan_id": scan.pk, "scanned_at": iso(scan.created_at), "severity_counts": _severity_counts(findings),
            "serious_findings": [f.title for f in findings.filter(severity__gte=Severity.HIGH).order_by("-severity")[:5]],
        })
    totals = _severity_counts(Finding.objects.filter(scan__in=latest.values("id")))
    data["scanner"] = {"total_scans": Scan.objects.count(), "targets_assessed": len(targets), "latest_scan_totals": totals, "targets": targets}

    items = EvidenceItem.objects.all()
    by_status = {row["integrity_status"]: row["n"] for row in items.values("integrity_status").annotate(n=Count("id"))}
    data["evidence"] = {
        "total": sum(by_status.values()),
        "verified": by_status.get("verified", 0), "not_yet_verified": by_status.get("unverified", 0),
        "failed_or_missing": by_status.get("failed", 0) + by_status.get("missing", 0),
        "type_mismatches": items.filter(extension_mismatch=True).count(), "high_risk": items.filter(risk_level="high").count(),
        "needs_attention": [{"evidence_id": i.evidence_id, "filename": i.original_filename, "integrity_status": i.get_integrity_status_display(),
                             "risk_level": i.risk_level, "mismatch": i.extension_mismatch}
                            for i in items.filter(integrity_status__in=["failed", "missing"]).order_by("-id")[:50]],
    }

    rule_titles = {r.id: r.title for r in SERVICE_RULES}
    grouped = (NetworkFinding.objects.filter(severity__gte=Severity.MEDIUM).values("rule_id", "title", "severity")
               .annotate(n=Count("id")).order_by("-severity", "-n")[:20])
    data["network"] = {
        "imports": NetworkImport.objects.count(), "hosts_up": NmapHost.objects.filter(state="up").count(),
        "medium_or_higher_findings": NetworkFinding.objects.filter(severity__gte=Severity.MEDIUM).count(),
        "top_findings": [{"rule": g["rule_id"], "title": rule_titles.get(g["rule_id"], g["title"]), "severity": Severity(g["severity"]).label,
                          "occurrences": g["n"]} for g in grouped],
    }

    cases = InvestigationCase.objects.all()
    status_counts = {row["status"]: row["n"] for row in cases.values("status").annotate(n=Count("id"))}
    today = timezone.now().date()
    overdue = CaseRemediation.objects.filter(status__in=["todo", "in_progress"], due_date__lt=today).exclude(case__status="closed")
    data["cases"] = {
        "total": sum(status_counts.values()), "by_status": {InvestigationCase.Status(k).label: v for k, v in status_counts.items()},
        "active": sum(v for k, v in status_counts.items() if k != "closed"),
        "urgent_open": [{"id": c.case_id, "title": c.title, "status": c.get_status_display(), "priority": c.get_priority_display(),
                         "assigned_to": c.assigned_to.get_username() if c.assigned_to else None}
                        for c in cases.exclude(status="closed").filter(priority__gte=InvestigationCase.Priority.HIGH).select_related("assigned_to").order_by("-priority", "id")[:50]],
        "open_remediation": CaseRemediation.objects.filter(status__in=["todo", "in_progress"]).exclude(case__status="closed").count(),
        "overdue_remediation": [{"case": r.case.case_id, "recommendation": r.title, "due_date": iso(r.due_date)}
                                for r in overdue.select_related("case").order_by("due_date")[:50]],
    }
    return data


# ---- audit log report -----------------------------------------------------------------------------
def _action_label(value):
    """Readable label for any stored audit action, including the Phase 6 plain-string actions."""
    if value in AuditAction.values:
        return AuditAction(value).label
    from audit.activity import LABELS
    return LABELS.get(value, value)


def build_audit_report(start, end, action: str = "") -> dict:
    """Events from ``start`` to ``end`` inclusive (dates, UTC), optionally one action."""
    data = _meta("audit", f"Audit log report {start} to {end}")
    lower = datetime.combine(start, time.min, tzinfo=dt_timezone.utc)
    upper = datetime.combine(end, time.min, tzinfo=dt_timezone.utc) + timedelta(days=1)
    qs = AuditEvent.objects.filter(timestamp__gte=lower, timestamp__lt=upper)
    if action in AuditAction.values:
        qs = qs.filter(action=action)
    total = qs.count()
    events = qs.order_by("timestamp", "id")[:MAX_ROWS]
    summary = {_action_label(row["action"]): row["n"] for row in qs.values("action").annotate(n=Count("id")).order_by("-n")}
    data["period"] = {"start": start.isoformat(), "end": end.isoformat(), "action_filter": _action_label(action) if action in AuditAction.values else "All events"}
    data["total_events"] = total
    data["truncated"] = total > MAX_ROWS
    data["summary"] = summary
    data["events"] = [{"timestamp": e.timestamp.isoformat(), "actor": e.actor_label, "action": e.get_action_display(),
                       "target": e.target, "detail": e.detail, "ip": e.ip_address} for e in events]
    return data
