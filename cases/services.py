"""Case workflows. Every change writes a timeline entry and a global audit event.

Closed cases are read-only until reopened. Nothing here deletes anything: notes and timeline
entries are append-only, and evidence/scans linked to a case are never modified (linking only
adds a relationship and, for evidence, a chain-of-custody entry).
"""

from __future__ import annotations

from django.db import transaction
from django.db.models import Count
from django.utils import timezone

from accounts.models import Role, User
from audit import services as audit
from audit.models import AuditAction
from forensics import services as forensic_services
from forensics.models import CustodyAction
from network_analysis.models import NetworkFinding
from notifications import hooks as notify_hooks
from scanner.models import Finding, Severity

from .models import CaseEvent, CaseFinding, CaseNote, CaseRemediation, InvestigationCase
from .workflow import WorkflowError, check_transition


class CaseError(Exception):
    """The change was refused. The message is safe to show to users."""


def assignable_users():
    return User.objects.filter(is_active=True, role__in=[Role.ADMIN, Role.INVESTIGATOR]).order_by("username")


def _label(user) -> str:
    return user.get_username() if user is not None else "system"


def record_event(case: InvestigationCase, kind: str, user, detail: str = "") -> CaseEvent:
    event = CaseEvent.objects.create(case=case, actor=user, actor_label=_label(user), kind=kind, detail=str(detail)[:1000])
    notify_hooks.case_event(case, kind, user, event.detail)  # Phase 6: notifications (never raises)
    return event


def _touch(case: InvestigationCase) -> None:
    case.save(update_fields=["updated_at"])


def _editable(case: InvestigationCase) -> None:
    if case.is_closed:
        raise CaseError("This case is closed. Reopen it before making changes.")


def _audit(request, user, case, detail: str, action=AuditAction.CASE_UPDATED) -> None:
    audit.record(action, request=request, actor=user, target=case.case_id, detail=detail)


# ---- create / details ------------------------------------------------------------
def create_case(user, *, title, description, priority, assigned_to=None, request=None) -> InvestigationCase:
    with transaction.atomic():
        case = InvestigationCase.objects.create(
            title=title, description=description, priority=priority, assigned_to=assigned_to,
            created_by=user, created_by_label=user.get_username(),
        )
        record_event(case, CaseEvent.Kind.CREATED, user, f"Created with priority {case.get_priority_display()}."
                     + (f" Assigned to {assigned_to.get_username()}." if assigned_to else ""))
        if assigned_to is not None:
            notify_hooks.case_event(case, CaseEvent.Kind.ASSIGNED, user, "Assigned when the case was created.")
    _audit(request, user, case, f"created: {title[:100]}", AuditAction.CASE_CREATED)
    return case


def update_details(case, user, *, title, description, priority, request=None) -> bool:
    _editable(case)
    changes = []
    if title != case.title:
        changes.append("title")
    if description != case.description:
        changes.append("description")
    if priority != case.priority:
        changes.append(f"priority {case.get_priority_display()} -> {InvestigationCase.Priority(priority).label}")
    if not changes:
        return False
    with transaction.atomic():
        case.title, case.description, case.priority = title, description, priority
        case.save()
        record_event(case, CaseEvent.Kind.DETAILS, user, "Changed: " + ", ".join(changes))
    _audit(request, user, case, "details changed: " + ", ".join(changes))
    return True


def change_status(case, user, new_status: str, resolution: str = "", request=None) -> None:
    old = case.status
    try:
        check_transition(old, new_status, resolution)
    except WorkflowError as exc:
        raise CaseError(str(exc)) from None
    with transaction.atomic():
        case.status = new_status
        if new_status == InvestigationCase.Status.CLOSED:
            case.closed_at, case.resolution = timezone.now(), resolution.strip()[:2000]
            detail = f"{old} -> {new_status}. Resolution: {case.resolution}"
        else:
            detail = f"{old} -> {new_status}."
            if old == InvestigationCase.Status.CLOSED:
                detail += f" Reopened (previous resolution: {case.resolution})"
                case.closed_at, case.resolution = None, ""
        case.save()
        record_event(case, CaseEvent.Kind.STATUS, user, detail)
    _audit(request, user, case, f"status {old} -> {new_status}")


def assign(case, user, assignee, request=None) -> bool:
    _editable(case)
    if assignee is not None and assignee not in assignable_users():
        raise CaseError("Cases can only be assigned to active administrators or investigators.")
    if assignee == case.assigned_to:
        return False
    previous = case.assigned_to.get_username() if case.assigned_to else "nobody"
    with transaction.atomic():
        case.assigned_to = assignee
        case.save()
        record_event(case, CaseEvent.Kind.ASSIGNED, user, f"Assigned: {previous} -> {assignee.get_username() if assignee else 'nobody'}")
    _audit(request, user, case, f"assigned to {assignee.get_username() if assignee else 'nobody'}")
    return True


# ---- notes, findings, remediation -------------------------------------------------
def add_note(case, user, body: str, request=None) -> CaseNote:
    _editable(case)
    with transaction.atomic():
        note = CaseNote.objects.create(case=case, author=user, author_label=user.get_username(), body=body[:2000])
        record_event(case, CaseEvent.Kind.NOTE, user, f"Note #{note.pk} added ({len(note.body)} characters).")
        _touch(case)
    _audit(request, user, case, f"note #{note.pk} added")
    return note


def add_finding(case, user, *, title, severity, description, request=None) -> CaseFinding:
    _editable(case)
    with transaction.atomic():
        finding = CaseFinding.objects.create(case=case, title=title, severity=severity, description=description, created_by_label=user.get_username())
        record_event(case, CaseEvent.Kind.FINDING_ADDED, user, f"{finding.get_severity_display()}: {title}")
        _touch(case)
    _audit(request, user, case, f"finding recorded: {title[:100]}")
    return finding


def update_finding_status(case, user, finding: CaseFinding, status: str, request=None) -> bool:
    _editable(case)
    if finding.case_id != case.pk:
        raise CaseError("That finding does not belong to this case.")
    if status == finding.status:
        return False
    old = finding.status
    with transaction.atomic():
        finding.status = status
        finding.save(update_fields=["status", "updated_at"])
        record_event(case, CaseEvent.Kind.FINDING_UPDATED, user, f"'{finding.title}': {old} -> {status}")
        _touch(case)
    _audit(request, user, case, f"finding '{finding.title[:60]}' {old} -> {status}")
    return True


def add_remediation(case, user, *, title, details, finding=None, owner=None, due_date=None, request=None) -> CaseRemediation:
    _editable(case)
    if finding is not None and finding.case_id != case.pk:
        raise CaseError("That finding does not belong to this case.")
    if owner is not None and owner not in assignable_users():
        raise CaseError("The owner must be an active administrator or investigator.")
    with transaction.atomic():
        item = CaseRemediation.objects.create(case=case, title=title, details=details, finding=finding, owner=owner,
                                              due_date=due_date, created_by_label=user.get_username())
        record_event(case, CaseEvent.Kind.REMEDIATION_ADDED, user, f"{title}" + (f" (due {due_date})" if due_date else ""))
        _touch(case)
    _audit(request, user, case, f"remediation added: {title[:100]}")
    return item


def update_remediation_status(case, user, item: CaseRemediation, status: str, request=None) -> bool:
    _editable(case)
    if item.case_id != case.pk:
        raise CaseError("That remediation item does not belong to this case.")
    if status == item.status:
        return False
    old = item.status
    with transaction.atomic():
        item.status = status
        item.save(update_fields=["status", "updated_at"])
        record_event(case, CaseEvent.Kind.REMEDIATION_UPDATED, user, f"'{item.title}': {old} -> {status}")
        _touch(case)
    _audit(request, user, case, f"remediation '{item.title[:60]}' {old} -> {status}")
    return True


# ---- linking ------------------------------------------------------------------------
LINK_KINDS = {"scan": ("scans", "Scan"), "evidence": ("evidence_items", "Evidence"), "network": ("network_imports", "Network import")}


def _item_label(kind: str, obj) -> str:
    if kind == "scan":
        return f"scan #{obj.pk} of {obj.host}"
    if kind == "evidence":
        return f"{obj.evidence_id} ({obj.original_filename})"
    return f"{obj.import_id} ({obj.original_filename})"


def link_item(case, user, kind: str, obj, request=None) -> None:
    _editable(case)
    manager = getattr(case, LINK_KINDS[kind][0])
    if manager.filter(pk=obj.pk).exists():
        raise CaseError("That item is already linked to this case.")
    with transaction.atomic():
        manager.add(obj)
        record_event(case, CaseEvent.Kind.LINKED, user, f"Linked {_item_label(kind, obj)}")
        _touch(case)
        if kind == "evidence":
            forensic_services.record_custody(obj, CustodyAction.CASE_LINKED, request=request, actor=user, detail=f"Linked to {case.case_id}: {case.title[:120]}")
            notify_hooks.evidence_attached(case, obj, user)
    _audit(request, user, case, f"linked {_item_label(kind, obj)}", AuditAction.CASE_LINKED)


def unlink_item(case, user, kind: str, obj, request=None) -> None:
    _editable(case)
    manager = getattr(case, LINK_KINDS[kind][0])
    if not manager.filter(pk=obj.pk).exists():
        raise CaseError("That item is not linked to this case.")
    with transaction.atomic():
        manager.remove(obj)
        record_event(case, CaseEvent.Kind.UNLINKED, user, f"Unlinked {_item_label(kind, obj)}")
        _touch(case)
        if kind == "evidence":
            forensic_services.record_custody(obj, CustodyAction.CASE_UNLINKED, request=request, actor=user, detail=f"Unlinked from {case.case_id}")
    _audit(request, user, case, f"unlinked {_item_label(kind, obj)}", AuditAction.CASE_LINKED)


# ---- read helpers -------------------------------------------------------------------
def related_findings(case, limit: int = 300) -> dict:
    """Automatic findings from the scans and network imports linked to the case (real saved data)."""
    scan_qs = Finding.objects.filter(scan__in=case.scans.all()).select_related("scan")
    net_qs = NetworkFinding.objects.filter(network_import__in=case.network_imports.all()).select_related("network_import")
    counts = {name: 0 for _v, name in reversed(Severity.choices)}
    for qs in (scan_qs, net_qs):
        for row in qs.values("severity").annotate(n=Count("id")):
            counts[Severity(row["severity"]).label] += row["n"]
    return {
        "scan": list(scan_qs.order_by("-severity", "scan_id", "check_id")[:limit]),
        "network": list(net_qs.order_by("-severity", "network_import_id", "rule_id")[:limit]),
        "counts": counts,
        "total": sum(counts.values()),
    }
