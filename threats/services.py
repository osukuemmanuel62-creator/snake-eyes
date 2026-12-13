"""Threat workflows. Every change writes a history row and a global audit event."""

from __future__ import annotations

from django.db import IntegrityError, transaction

from accounts.models import Role, User
from audit import services as audit
from audit.activity import Phase6Action
from cases.models import InvestigationCase
from notifications import services as notifications
from notifications.models import Notification

from .models import Threat, ThreatAsset, ThreatNote, ThreatUpdate


class ThreatError(Exception):
    """The change was refused. The message is safe to show to users."""


def owners():
    return User.objects.filter(is_active=True, role__in=[Role.ADMIN, Role.INVESTIGATOR]).order_by("username")


def _log(threat, kind, user, detail=""):
    return ThreatUpdate.objects.create(threat=threat, actor=user, actor_label=user.get_username(), kind=kind, detail=str(detail)[:1000])


def _audit(request, user, threat, detail, action=Phase6Action.THREAT_UPDATED):
    audit.record(action, request=request, actor=user, target=threat.threat_id, detail=detail)


def _tell_owner(threat, user, title, message):
    notifications.notify([threat.owner], Notification.Kind.THREAT, title, f"{threat.threat_id} {threat.title[:100]}. {message}",
                         url=f"/threats/{threat.pk}/", actor=user,
                         level=Notification.Level.CRITICAL if threat.severity >= 4 else Notification.Level.INFO)


def _editable(threat):
    if threat.is_closed:
        raise ThreatError("This threat is closed. Reopen it (change its status) before making other changes.")


def create_threat(user, *, title, description, category, severity, source="", first_seen=None, owner=None, request=None) -> Threat:
    if owner is not None and owner not in owners():
        raise ThreatError("The owner must be an active administrator or investigator.")
    with transaction.atomic():
        threat = Threat.objects.create(title=title, description=description, category=category, severity=severity, source=source,
                                       first_seen=first_seen, owner=owner, created_by=user, created_by_label=user.get_username())
        _log(threat, ThreatUpdate.Kind.CREATED, user,
             f"Recorded as {threat.get_severity_display()} {threat.get_category_display()}." + (f" Owner: {owner.get_username()}." if owner else ""))
        if owner is not None:
            _tell_owner(threat, user, "A threat was assigned to you", "You are now the owner.")
    _audit(request, user, threat, f"created: {title[:100]}", Phase6Action.THREAT_CREATED)
    return threat


def update_details(threat, user, *, title, description, category, severity, source, first_seen, request=None) -> bool:
    _editable(threat)
    changes, kinds = [], set()
    if title != threat.title:
        changes.append("title")
    if description != threat.description:
        changes.append("description")
    if category != threat.category:
        changes.append(f"category {threat.get_category_display()} -> {Threat.Category(category).label}")
    if source != threat.source:
        changes.append("source")
    if first_seen != threat.first_seen:
        changes.append("first seen")
    severity_changed = severity != threat.severity
    old_severity = threat.get_severity_display()
    if not changes and not severity_changed:
        return False
    with transaction.atomic():
        threat.title, threat.description, threat.category, threat.source, threat.first_seen = title, description, category, source, first_seen
        threat.severity = severity
        threat.save()
        if changes:
            _log(threat, ThreatUpdate.Kind.DETAILS, user, "Changed: " + ", ".join(changes))
        if severity_changed:
            _log(threat, ThreatUpdate.Kind.SEVERITY, user, f"{old_severity} -> {threat.get_severity_display()}")
            _tell_owner(threat, user, "Threat severity changed", f"{old_severity} -> {threat.get_severity_display()}.")
        elif changes:
            _tell_owner(threat, user, "Threat updated", "Changed: " + ", ".join(changes))
    _audit(request, user, threat, "details changed: " + ", ".join(changes + (["severity"] if severity_changed else [])))
    return True


def change_status(threat, user, new_status: str, request=None) -> bool:
    if new_status not in Threat.Status.values:
        raise ThreatError("Choose a valid status.")
    if new_status == threat.status:
        return False
    old = threat.status
    with transaction.atomic():
        threat.status = new_status
        threat.save()
        _log(threat, ThreatUpdate.Kind.STATUS, user, f"{old} -> {new_status}")
        _tell_owner(threat, user, "Threat status changed", f"{old} -> {new_status}.")
    _audit(request, user, threat, f"status {old} -> {new_status}")
    return True


def assign_owner(threat, user, owner, request=None) -> bool:
    _editable(threat)
    if owner is not None and owner not in owners():
        raise ThreatError("The owner must be an active administrator or investigator.")
    if owner == threat.owner:
        return False
    previous = threat.owner.get_username() if threat.owner else "nobody"
    with transaction.atomic():
        threat.owner = owner
        threat.save()
        _log(threat, ThreatUpdate.Kind.OWNER, user, f"{previous} -> {owner.get_username() if owner else 'nobody'}")
        if owner is not None:
            _tell_owner(threat, user, "A threat was assigned to you", "You are now the owner.")
    _audit(request, user, threat, f"owner {previous} -> {owner.get_username() if owner else 'nobody'}")
    return True


def add_note(threat, user, body: str, request=None) -> ThreatNote:
    _editable(threat)
    with transaction.atomic():
        note = ThreatNote.objects.create(threat=threat, author=user, author_label=user.get_username(), body=body[:3000])
        _log(threat, ThreatUpdate.Kind.NOTE, user, f"Note #{note.pk} added ({len(note.body)} characters).")
        threat.save(update_fields=["updated_at"])
        _tell_owner(threat, user, "Note added to a threat", f"Note #{note.pk} was added.")
    _audit(request, user, threat, f"note #{note.pk} added")
    return note


def add_asset(threat, user, *, name, asset_type, impact="", request=None) -> ThreatAsset:
    _editable(threat)
    try:
        with transaction.atomic():
            asset = ThreatAsset.objects.create(threat=threat, name=name, asset_type=asset_type, impact=impact, added_by_label=user.get_username())
            _log(threat, ThreatUpdate.Kind.ASSET_ADDED, user, f"{asset.get_asset_type_display()}: {name}")
            threat.save(update_fields=["updated_at"])
    except IntegrityError:
        raise ThreatError("That asset is already recorded for this threat.") from None
    _audit(request, user, threat, f"asset added: {name[:80]}")
    return asset


def remove_asset(threat, user, asset: ThreatAsset, request=None) -> None:
    _editable(threat)
    if asset.threat_id != threat.pk:
        raise ThreatError("That asset does not belong to this threat.")
    with transaction.atomic():
        label = f"{asset.get_asset_type_display()}: {asset.name}"
        asset.delete()
        _log(threat, ThreatUpdate.Kind.ASSET_REMOVED, user, label)
        threat.save(update_fields=["updated_at"])
    _audit(request, user, threat, f"asset removed: {label[:80]}")


def link_case(threat, user, case: InvestigationCase, request=None) -> None:
    _editable(threat)
    if threat.cases.filter(pk=case.pk).exists():
        raise ThreatError("That case is already linked to this threat.")
    with transaction.atomic():
        threat.cases.add(case)
        _log(threat, ThreatUpdate.Kind.CASE_LINKED, user, f"{case.case_id} {case.title[:100]}")
        threat.save(update_fields=["updated_at"])
        notifications.notify([case.assigned_to, case.created_by], Notification.Kind.THREAT, "A threat was linked to your case",
                             f"{threat.threat_id} {threat.title[:100]} is now linked to {case.case_id}.", url=f"/cases/{case.pk}/", actor=user)
    _audit(request, user, threat, f"linked to {case.case_id}")


def unlink_case(threat, user, case: InvestigationCase, request=None) -> None:
    _editable(threat)
    if not threat.cases.filter(pk=case.pk).exists():
        raise ThreatError("That case is not linked to this threat.")
    with transaction.atomic():
        threat.cases.remove(case)
        _log(threat, ThreatUpdate.Kind.CASE_UNLINKED, user, case.case_id)
        threat.save(update_fields=["updated_at"])
    _audit(request, user, threat, f"unlinked from {case.case_id}")
