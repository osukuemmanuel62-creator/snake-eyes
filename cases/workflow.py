"""Case status workflow rules (pure Python, no Django).

Statuses: open -> in progress -> in review -> closed. Any open status may move to any other,
and closing requires a written resolution. A closed case is read-only until it is reopened.
"""

from __future__ import annotations

STATUSES = ("open", "in_progress", "in_review", "closed")
ACTIVE = ("open", "in_progress", "in_review")

_TRANSITIONS = {
    "open": {"in_progress", "in_review", "closed"},
    "in_progress": {"open", "in_review", "closed"},
    "in_review": {"open", "in_progress", "closed"},
    "closed": {"open"},  # reopening only
}


class WorkflowError(ValueError):
    """The requested change is not allowed. The message is safe to show to users."""


def check_transition(old: str, new: str, resolution: str = "") -> None:
    if old not in _TRANSITIONS or new not in _TRANSITIONS:
        raise WorkflowError("Unknown case status.")
    if old == new:
        raise WorkflowError("The case already has that status.")
    if new not in _TRANSITIONS[old]:
        raise WorkflowError("A closed case must be reopened before it can change to that status.")
    if new == "closed" and not resolution.strip():
        raise WorkflowError("Enter a resolution summary before closing the case.")


def is_editable(status: str) -> bool:
    """Closed cases cannot be edited, annotated or relinked until reopened."""
    return status != "closed"
