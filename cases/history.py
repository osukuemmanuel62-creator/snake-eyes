"""Status, priority and assignment history, derived from the append-only case timeline (pure Python, no Django).

``cases.services`` writes timeline details in a fixed format, for example ``"open -> in_progress."`` for a status
change and ``"Changed: title, priority Medium -> High"`` for a priority change. These helpers read those entries
back, so history needs no schema change and cannot drift from what actually happened. Entries they cannot
read are ignored rather than guessed.
"""

from __future__ import annotations

import re
from collections import Counter

_STATUS = re.compile(r"^(open|in_progress|in_review|closed) -> (open|in_progress|in_review|closed)\.")
_PRIORITY = re.compile(r"priority (Low|Medium|High|Critical) -> (Low|Medium|High|Critical)")
_CREATED_PRIORITY = re.compile(r"Created with priority (Low|Medium|High|Critical)\.")
_CREATED_ASSIGNEE = re.compile(r"Assigned to (\S+?)\.")
_ASSIGNED = re.compile(r"^Assigned: (.+?) -> (.+)$")

STATUS_LABELS = {"open": "Open", "in_progress": "In progress", "in_review": "In review", "closed": "Closed"}


def _row(event, **extra) -> dict:
    return {"timestamp": event.timestamp, "actor": event.actor_label or "system", **extra}


def status_history(events) -> list[dict]:
    """Every status change, oldest first, starting with the status the case was created in ('open')."""
    rows = []
    for e in events:
        if e.kind == "created":
            rows.append(_row(e, old=None, new="open", old_label="", new_label="Open", note="Case created"))
        elif e.kind == "status_changed":
            m = _STATUS.match(e.detail or "")
            if m:
                note = ""
                if "Resolution:" in e.detail:
                    note = e.detail.split("Resolution:", 1)[1].strip()
                rows.append(_row(e, old=m.group(1), new=m.group(2), old_label=STATUS_LABELS[m.group(1)], new_label=STATUS_LABELS[m.group(2)], note=note))
    return rows


def priority_history(events) -> list[dict]:
    rows = []
    for e in events:
        if e.kind == "created":
            m = _CREATED_PRIORITY.search(e.detail or "")
            if m:
                rows.append(_row(e, old=None, new=m.group(1)))
        elif e.kind == "details_updated":
            m = _PRIORITY.search(e.detail or "")
            if m:
                rows.append(_row(e, old=m.group(1), new=m.group(2)))
    return rows


def assignment_history(events) -> list[dict]:
    rows = []
    for e in events:
        if e.kind == "created":
            m = _CREATED_ASSIGNEE.search(e.detail or "")
            if m:
                rows.append(_row(e, old="nobody", new=m.group(1)))
        elif e.kind == "assigned":
            m = _ASSIGNED.match(e.detail or "")
            if m:
                rows.append(_row(e, old=m.group(1), new=m.group(2)))
    return rows


def activity_by_actor(events) -> list[tuple[str, int]]:
    """(investigator, number of timeline entries), busiest first."""
    counts = Counter((e.actor_label or "system") for e in events)
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))


def time_in_status(events, now) -> dict[str, float]:
    """Seconds the case has spent in each status, from the status history (``now`` closes the last interval)."""
    rows = status_history(events)
    totals: dict[str, float] = {}
    for current, following in zip(rows, rows[1:] + [None]):
        end = following["timestamp"] if following else now
        totals[current["new"]] = totals.get(current["new"], 0.0) + max((end - current["timestamp"]).total_seconds(), 0.0)
    return totals
