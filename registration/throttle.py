"""Best-effort per-client limits kept in Django's cache.

These slow down automated abuse from one address. The limits that protect individual accounts (code guessing, code
resending) are stored in the database instead, so they hold even with several server processes.
"""

from __future__ import annotations

import hashlib

from django.conf import settings
from django.core.cache import cache


def client_ip(request) -> str:
    """The client address. X-Forwarded-For is used only if REGISTRATION_TRUST_FORWARDED_FOR is on (behind Render's proxy);
    the right-most entry is the one added by the nearest proxy and cannot be forged by the visitor."""
    if getattr(settings, "REGISTRATION_TRUST_FORWARDED_FOR", False):
        forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "")
        parts = [p.strip() for p in forwarded.split(",") if p.strip()]
        if parts:
            return parts[-1][:64]
    return request.META.get("REMOTE_ADDR") or "unknown"


def allow(scope: str, ident: str, limit: int, window_seconds: int) -> bool:
    """Count one event; return False once ``limit`` events have happened in the window."""
    digest = hashlib.sha256(ident.encode("utf-8")).hexdigest()[:32]
    key = f"reg:{scope}:{digest}"
    cache.add(key, 0, window_seconds)
    try:
        count = cache.incr(key)
    except ValueError:
        cache.set(key, 1, window_seconds)
        count = 1
    return count <= limit
