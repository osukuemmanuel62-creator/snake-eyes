from __future__ import annotations

from django.conf import settings

from .models import Module
from .navigation import build_navigation
from .phases import RELEASED_PHASE


def navigation(request):
    """Make the sidebar structure available to every template for signed-in users."""
    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated:
        return {}
    match = getattr(request, "resolver_match", None)
    current = match.view_name if match and match.view_name else ""
    modules = {m.slug: m for m in Module.objects.all()}
    return {
        "nav_sections": build_navigation(user, current, modules),
        "app_version": settings.APP_VERSION,
        "released_phase": RELEASED_PHASE,
    }
