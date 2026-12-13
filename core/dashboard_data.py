"""Numbers, chart data, alerts and the activity feed for the Phase 6 dashboard.

Everything is computed from saved records (nothing is simulated). Role rules: audit-derived items are only
included for users who may see the audit log, and report counts exclude audit-log reports for everyone else.
"""

from __future__ import annotations

from datetime import timedelta

from django.db.models import Count
from django.db.models.functions import TruncDate
from django.urls import reverse
from django.utils import timezone

from audit.models import AuditEvent
from cases.models import CaseEvent, CaseRemediation, InvestigationCase
from forensics.models import EvidenceItem
from notifications.models import Notification
from reports.models import GeneratedReport
from scanner.models import Scan, Severity
from threats.models import Threat

from . import charts

DAYS = 30


def _days(now):
    start = (now - timedelta(days=DAYS - 1)).date()
    return [start + timedelta(days=i) for i in range(DAYS)]


def _per_day(qs, field: str) -> dict:
    return {r["d"]: r["n"] for r in qs.annotate(d=TruncDate(field)).values("d").annotate(n=Count("id")).order_by()}


def _activity_chart(now) -> dict:
    days = _days(now)
    since = now - timedelta(days=DAYS)
    scans = _per_day(Scan.objects.filter(created_at__gte=since), "created_at")
    evidence = _per_day(EvidenceItem.objects.filter(uploaded_at__gte=since), "uploaded_at")
    events = _per_day(CaseEvent.objects.filter(timestamp__gte=since), "timestamp")
    series = [{"name": "Scans", "values": [scans.get(d, 0) for d in days], "color": "var(--cyan)"},
              {"name": "Evidence uploads", "values": [evidence.get(d, 0) for d in days], "color": "var(--green)"},
              {"name": "Case activity", "values": [events.get(d, 0) for d in days], "color": "#4c8dff"}]
    return charts.spec("line", [d.strftime("%d %b") for d in days], series, title="Operations, last 30 days", unit="", empty="No scans, evidence or case activity in the last 30 days")


def _severity_chart(severity_rows) -> dict:
    ordered = [r for r in severity_rows]  # already Critical..Informational
    labels = [r["name"] for r in ordered]
    return charts.spec("donut", labels, [{"name": "Findings", "values": [r["n"] for r in ordered], "colors": [charts.SEVERITY_COLOURS.get(n, "var(--faint)") for n in labels]}],
                       title="Findings by severity", unit="findings", empty="No scan findings yet", center_label="findings")


def _case_chart() -> dict:
    counts = {r["status"]: r["n"] for r in InvestigationCase.objects.values("status").annotate(n=Count("id")).order_by()}
    labels = [label for _v, label in InvestigationCase.Status.choices]
    colours = {"open": "var(--cyan)", "in_progress": "var(--amber)", "in_review": "#9b7bff", "closed": "var(--faint)"}
    return charts.spec("bar", labels, [{"name": "Cases", "values": [counts.get(v, 0) for v, _l in InvestigationCase.Status.choices], "color": "var(--cyan)"}],
                       title="Cases by status", unit="cases", empty="No cases yet")


def _priority_chart() -> dict:
    active = InvestigationCase.objects.exclude(status=InvestigationCase.Status.CLOSED)
    counts = {r["priority"]: r["n"] for r in active.values("priority").annotate(n=Count("id")).order_by()}
    order = list(reversed(InvestigationCase.Priority.choices))
    return charts.spec("hbar", [label for _v, label in order], [{"name": "Active cases", "values": [counts.get(v, 0) for v, _l in order],
                                                              "colors": ["#ff5c75", "#ff8a5c", "var(--amber)", "var(--cyan)"]}],
                       title="Active cases by priority", unit="cases", empty="No active cases")


def _reports(user, now) -> dict:
    qs = GeneratedReport.objects.all()
    if not user.can_view_audit:
        qs = qs.exclude(kind=GeneratedReport.Kind.AUDIT)
    by_kind = {r["kind"]: r["n"] for r in qs.values("kind").annotate(n=Count("id")).order_by()}
    last30 = qs.filter(created_at__gte=now - timedelta(days=30)).count()
    kinds = [(v, l) for v, l in GeneratedReport.Kind.choices if v != "audit" or user.can_view_audit]
    return {
        "total": qs.count(), "last30": last30, "latest": qs.select_related("case").first(),
        "chart": charts.spec("hbar", [l for _v, l in kinds], [{"name": "Reports", "values": [by_kind.get(v, 0) for v, _l in kinds], "color": "var(--cyan)"}],
                             title="Reports generated, by type", unit="reports", empty="No reports generated yet"),
    }


def _threat_stats() -> dict:
    active = Threat.objects.exclude(status__in=[Threat.Status.CLOSED, Threat.Status.FALSE_POSITIVE])
    counts = {r["severity"]: r["n"] for r in active.values("severity").annotate(n=Count("id")).order_by()}
    order = list(reversed(Severity.choices))
    return {"total": Threat.objects.count(), "active": active.count(), "critical": counts.get(Severity.CRITICAL, 0),
            "chart": charts.spec("hbar", [l for _v, l in order], [{"name": "Active threats", "values": [counts.get(v, 0) for v, _l in order],
                                                                 "colors": [charts.SEVERITY_COLOURS.get(l, "var(--faint)") for _v, l in order]}],
                                 title="Active threats by severity", unit="threats", empty="No active threats recorded")}


def _alerts(user, now) -> list[dict]:
    """Conditions that deserve attention, each from real saved data and each linking to where it can be handled."""
    out = []
    unread = Notification.objects.filter(recipient=user, read_at__isnull=True)
    n = unread.count()
    if n:
        out.append({"level": "info", "text": f"You have {n} unread notification{'s' if n != 1 else ''}.", "url": reverse("notifications:list") + "?show=unread", "link": "Open"})
    bad = EvidenceItem.objects.filter(integrity_status__in=["failed", "missing"]).count()
    if bad:
        out.append({"level": "critical", "text": f"{bad} evidence item{'s' if bad != 1 else ''} failed the integrity check.", "url": reverse("forensics:vault") + "?integrity=failed", "link": "Review"})
    crit_cases = InvestigationCase.objects.filter(priority=InvestigationCase.Priority.CRITICAL).exclude(status=InvestigationCase.Status.CLOSED).count()
    if crit_cases:
        out.append({"level": "critical", "text": f"{crit_cases} active case{'s are' if crit_cases != 1 else ' is'} Critical priority.", "url": reverse("cases:list") + "?priority=4&status=active", "link": "Open"})
    overdue = CaseRemediation.objects.filter(status__in=["todo", "in_progress"], due_date__lt=now.date()).exclude(case__status="closed").count()
    if overdue:
        out.append({"level": "warning", "text": f"{overdue} remediation action{'s are' if overdue != 1 else ' is'} overdue.", "url": reverse("cases:list") + "?overdue=1", "link": "Review"})
    crit_threats = Threat.objects.filter(severity=Severity.CRITICAL).exclude(status__in=["closed", "false_positive"]).count()
    if crit_threats:
        out.append({"level": "critical", "text": f"{crit_threats} active threat{'s are' if crit_threats != 1 else ' is'} rated Critical.", "url": reverse("threats:list") + "?severity=4&status=active", "link": "Open"})
    if user.can_view_audit:
        failed = AuditEvent.objects.filter(timestamp__gte=now - timedelta(hours=24), action__in=["auth.login_failed", "auth.login_locked"]).count()
        if failed >= 5:
            out.append({"level": "warning", "text": f"{failed} failed or blocked sign-ins in the last 24 hours.", "url": reverse("audit:list") + "?action=auth.login_failed", "link": "Review"})
    return out


def _feed(now, limit: int = 12) -> list[dict]:
    """The newest activity across cases, scans, evidence and reports (merged and sorted by time)."""
    since = now - timedelta(days=90)
    rows = []
    for e in CaseEvent.objects.filter(timestamp__gte=since).select_related("case").order_by("-timestamp")[:limit]:
        rows.append({"when": e.timestamp, "tone": "info", "text": f"{e.case.case_id}: {e.get_kind_display()}", "sub": f"{e.actor_label or 'system'}. {e.detail[:90]}",
                     "url": reverse("cases:detail", args=[e.case_id]), "kind": "Case"})
    for s in Scan.objects.filter(created_at__gte=since).order_by("-created_at")[:limit]:
        rows.append({"when": s.created_at, "tone": "info" if s.status == "completed" else "warn", "text": f"Scan #{s.pk} of {s.host} ({s.get_status_display().lower()})",
                     "sub": s.requested_by_label or "system", "url": reverse("scanner:scan_detail", args=[s.pk]), "kind": "Scan"})
    for ev in EvidenceItem.objects.filter(uploaded_at__gte=since).order_by("-uploaded_at")[:limit]:
        rows.append({"when": ev.uploaded_at, "tone": "danger" if ev.integrity_status in ("failed", "missing") else "info", "text": f"{ev.evidence_id} {ev.original_filename[:60]} uploaded",
                     "sub": f"{ev.uploaded_by_label or 'system'}. {ev.get_integrity_status_display()}", "url": reverse("forensics:item_detail", args=[ev.pk]), "kind": "Evidence"})
    rows.sort(key=lambda r: r["when"], reverse=True)
    return rows[:limit]


def build(user) -> dict:
    now = timezone.now()
    reports = _reports(user, now)
    return {
        "activity_chart": _activity_chart(now), "case_chart": _case_chart(), "priority_chart": _priority_chart(),
        "report_stats": reports, "threat_stats": _threat_stats(), "alerts": _alerts(user, now), "feed": _feed(now),
        "recent_notifications": list(Notification.objects.filter(recipient=user).order_by("-created_at")[:5]),
        "unread_total": Notification.objects.filter(recipient=user, read_at__isnull=True).count(),
    }
