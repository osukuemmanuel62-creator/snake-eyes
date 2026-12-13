"""Create and read notifications. ``notify`` never raises: a notification problem must not break the action that caused it."""

from __future__ import annotations

import logging

from django.db import transaction
from django.utils import timezone

from accounts.models import Role, User

from .models import Notification

logger = logging.getLogger("snakeeyes.notifications")


def safe_internal_path(url: str) -> str:
    """Return ``url`` only if it is an internal absolute path; anything else becomes ''."""
    if not isinstance(url, str) or not url.startswith("/") or url.startswith("//") or "\\" in url or "\n" in url or "\r" in url:
        return ""
    return url[:200]


def notify(recipients, kind, title, message="", *, url="", level=Notification.Level.INFO, actor=None) -> int:
    """Create one notification per distinct, active recipient (never the actor). Returns how many were created."""
    actor_id = getattr(actor, "pk", None)
    seen, rows = set(), []
    for user in recipients:
        if user is None or user.pk in seen or user.pk == actor_id or not user.is_active:
            continue
        seen.add(user.pk)
        rows.append(Notification(
            recipient=user, kind=kind, level=level, title=str(title)[:200], message=str(message)[:500],
            url=safe_internal_path(url), actor_label=actor.get_username() if actor is not None else "system",
        ))
    if not rows:
        return 0
    try:
        with transaction.atomic():  # savepoint: a failure here must not poison an outer transaction
            Notification.objects.bulk_create(rows)
    except Exception:  # noqa: BLE001
        logger.exception("Could not create notifications (%s)", kind)
        return 0
    return len(rows)


def admins():
    return User.objects.filter(is_active=True, role=Role.ADMIN)


def unread_count(user) -> int:
    if not getattr(user, "is_authenticated", False):
        return 0
    return Notification.objects.filter(recipient=user, read_at__isnull=True).count()


def mark_read(user, pk: int) -> bool:
    return bool(Notification.objects.filter(recipient=user, pk=pk, read_at__isnull=True).update(read_at=timezone.now()))


def mark_all_read(user) -> int:
    return Notification.objects.filter(recipient=user, read_at__isnull=True).update(read_at=timezone.now())
