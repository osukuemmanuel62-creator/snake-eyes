from __future__ import annotations

from .services import unread_count


def unread(request):
    """Unread-notification count for the top bar (one small indexed query per page)."""
    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated:
        return {}
    return {"unread_notifications": unread_count(user)}
