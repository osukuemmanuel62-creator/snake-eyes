"""Turns investigation events into notifications. Called from ``cases.services.record_event``.

It deliberately imports nothing from ``cases`` (the dependency runs the other way) and works from the
case object it is given.
"""

from __future__ import annotations

import logging

from django.urls import reverse

from .models import Notification
from .services import admins, notify

logger = logging.getLogger("snakeeyes.notifications")

# CaseEvent kinds that mean "the case changed".
UPDATE_KINDS = {"details_updated", "status_changed", "note_added", "finding_added", "finding_updated",
                "remediation_added", "remediation_updated", "linked", "unlinked"}


def _case_people(case):
    return [case.assigned_to, case.created_by]


def _url(case) -> str:
    return reverse("cases:detail", args=[case.pk])


def _important(kind: str, detail: str):
    """Return (title, level) if the event is an important investigation event, else None."""
    if kind == "status_changed":
        if "-> closed" in detail:
            return "Case closed", Notification.Level.WARNING
        if "-> in_review" in detail:
            return "Case ready for review", Notification.Level.WARNING
        if detail.startswith("closed ->"):
            return "Case reopened", Notification.Level.WARNING
    if kind == "details_updated" and "-> Critical" in detail:
        return "Case priority raised to Critical", Notification.Level.CRITICAL
    if kind == "finding_added" and (detail.startswith("Critical:") or detail.startswith("High:")):
        level = Notification.Level.CRITICAL if detail.startswith("Critical:") else Notification.Level.WARNING
        return "High-severity finding recorded", level
    return None


def case_event(case, kind: str, actor, detail: str = "") -> None:
    """One notification decision per case event. Never raises."""
    try:
        name = f"{case.case_id} {case.title}"[:120]
        url = _url(case)
        if kind == "assigned":
            if case.assigned_to is not None:
                notify([case.assigned_to], Notification.Kind.CASE_ASSIGNED, "A case was assigned to you", f"{name}. {detail}",
                       url=url, actor=actor)
            return
        if kind == "report_generated":
            notify(_case_people(case), Notification.Kind.REPORT_GENERATED, "A report was generated for your case", f"{name}. {detail}",
                   url=url, actor=actor)
            return
        important = _important(kind, detail)
        if important is not None:
            title, level = important
            notify(_case_people(case) + list(admins()), Notification.Kind.IMPORTANT, title, f"{name}. {detail}", url=url, level=level, actor=actor)
            return
        if kind in UPDATE_KINDS and not detail.startswith(("Linked EV-", "Unlinked EV-")):
            notify(_case_people(case), Notification.Kind.CASE_UPDATED, "Case updated", f"{name}. {detail}", url=url, actor=actor)
    except Exception:  # noqa: BLE001
        logger.exception("Notification hook failed for case event %s", kind)


def evidence_attached(case, evidence, actor) -> None:
    try:
        notify(_case_people(case), Notification.Kind.EVIDENCE_ATTACHED, "New evidence attached to a case",
               f"{evidence.evidence_id} ({evidence.original_filename[:80]}) was linked to {case.case_id} {case.title[:80]}.",
               url=_url(case), actor=actor)
    except Exception:  # noqa: BLE001
        logger.exception("Notification hook failed for evidence link")


def report_ready(report, actor) -> None:
    """Tell the person who generated a report that it is ready (case people are told through the case event)."""
    try:
        notify([actor], Notification.Kind.REPORT_GENERATED, f"{report.report_id} is ready", report.title[:200],
               url=reverse("reports:view", args=[report.pk]), actor=None)
    except Exception:  # noqa: BLE001
        logger.exception("Notification hook failed for report")
