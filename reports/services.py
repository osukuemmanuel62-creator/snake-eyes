"""Generate and store report snapshots. Every generation is audited."""

from __future__ import annotations

from datetime import timedelta

from audit import services as audit
from audit.models import AuditAction
from cases.models import CaseEvent
from cases.services import record_event

from notifications import hooks as notify_hooks

from . import builders, snapshot
from .models import GeneratedReport

MAX_SNAPSHOT_BYTES = 10_000_000
MAX_AUDIT_RANGE = timedelta(days=366)


class ReportError(Exception):
    """The report could not be generated. The message is safe to show to users."""


def _store(kind, title, data, user, request, *, case=None, parameters=None) -> GeneratedReport:
    try:
        clean = snapshot.normalize(data)
    except snapshot.SnapshotError as exc:
        raise ReportError(str(exc)) from None
    if len(snapshot.canonical_json(clean)) > MAX_SNAPSHOT_BYTES:
        raise ReportError("The report is too large to store. Narrow the selection and try again.")
    report = GeneratedReport.objects.create(
        kind=kind, title=title[:200], snapshot=clean, sha256=snapshot.digest(clean), parameters=parameters or {},
        case=case, created_by=user, created_by_label=user.get_username(),
    )
    audit.record(AuditAction.REPORT_GENERATED, request=request, actor=user, target=report.report_id, detail=f"{kind}: {title[:100]}")
    if case is not None:
        record_event(case, CaseEvent.Kind.REPORT, user, f"Report {report.report_id} generated.")
    notify_hooks.report_ready(report, user)
    return report


def generate_case_report(case, user, request=None) -> GeneratedReport:
    data = builders.build_case_report(case)
    return _store(GeneratedReport.Kind.CASE, data["title"], data, user, request, case=case, parameters={"case": case.case_id})


def generate_posture_report(user, request=None) -> GeneratedReport:
    data = builders.build_posture_report()
    return _store(GeneratedReport.Kind.POSTURE, data["title"], data, user, request)


def generate_audit_report(user, start, end, action: str = "", request=None) -> GeneratedReport:
    if end < start:
        raise ReportError("The end date must not be before the start date.")
    if end - start > MAX_AUDIT_RANGE:
        raise ReportError("Choose a period of at most 366 days.")
    data = builders.build_audit_report(start, end, action)
    return _store(GeneratedReport.Kind.AUDIT, data["title"], data, user, request,
                  parameters={"start": start.isoformat(), "end": end.isoformat(), "action": action})
