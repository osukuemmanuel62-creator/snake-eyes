"""Helpers for writing audit events. Always use ``record()`` rather than the model."""

from __future__ import annotations

import ipaddress
import logging

from .models import AuditEvent

logger = logging.getLogger("snakeeyes.audit")


def client_ip(request) -> str | None:
    """Return the connecting IP address, or None if it is missing/invalid.

    Uses REMOTE_ADDR only. X-Forwarded-For is client-controlled, so it must not be
    trusted unless a known reverse proxy sets it (a production topic for Phase 6).
    """
    if request is None:
        return None
    raw = request.META.get("REMOTE_ADDR", "")
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return None


def record(
    action: str,
    *,
    request=None,
    actor=None,
    actor_label: str = "",
    target: str = "",
    detail: str = "",
) -> AuditEvent | None:
    """Write one audit event. Never raises: a logging failure must not break the action."""
    if actor is None and request is not None:
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            actor = user
    label = actor.get_username() if actor is not None else actor_label

    try:
        return AuditEvent.objects.create(
            actor=actor,
            actor_label=str(label)[:150],
            action=action,
            target=str(target)[:200],
            detail=str(detail)[:1000],
            ip_address=client_ip(request),
            user_agent=(request.META.get("HTTP_USER_AGENT", "")[:300] if request is not None else ""),
        )
    except Exception:  # noqa: BLE001 - deliberately broad, see docstring
        logger.exception("Failed to write audit event %s", action)
        return None
