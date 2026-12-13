"""Very small brute-force protection for the login form.

Failed sign-ins are counted in Django's cache, per (IP + username) and per IP.
When a limit is reached, further attempts are refused for the rest of the window,
*even with a correct password*. The default in-memory cache is per-process, which
is fine for development; use a shared cache (e.g. Redis) in production.
"""

from __future__ import annotations

import hashlib

from django.core.cache import cache

WINDOW_SECONDS = 15 * 60
MAX_ATTEMPTS_PER_ACCOUNT = 5
MAX_ATTEMPTS_PER_IP = 20


def _ip(request) -> str:
    # REMOTE_ADDR is used on purpose: X-Forwarded-For can be forged by clients.
    return request.META.get("REMOTE_ADDR") or "unknown"


def _keys(request, username: str) -> list[tuple[str, int]]:
    ip = _ip(request)
    name = username.strip().lower()[:150]
    digest = hashlib.sha256(f"{ip}|{name}".encode("utf-8")).hexdigest()
    return [
        (f"login-fail:acct:{digest}", MAX_ATTEMPTS_PER_ACCOUNT),
        (f"login-fail:ip:{ip}", MAX_ATTEMPTS_PER_IP),
    ]


def is_locked(request, username: str) -> bool:
    return any(cache.get(key, 0) >= limit for key, limit in _keys(request, username))


def register_failure(request, username: str) -> None:
    for key, _limit in _keys(request, username):
        cache.add(key, 0, WINDOW_SECONDS)  # starts the window on the first failure
        try:
            cache.incr(key)
        except ValueError:  # key expired between add() and incr()
            cache.set(key, 1, WINDOW_SECONDS)


def reset(request, username: str) -> None:
    # Only the per-account counter is cleared; the per-IP counter keeps counting.
    cache.delete(_keys(request, username)[0][0])
