"""Template helpers: inline SVG icons that inherit the current text colour."""

from __future__ import annotations

from django import template
from django.utils.html import format_html
from django.utils.safestring import mark_safe

register = template.Library()

# Hand-drawn 24x24 stroke icons. The markup is a trusted constant (never user input).
_ICONS = {
    "dashboard": '<rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/>',
    "scanner": '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4"/><path d="M12 12 19 5"/>',
    "history": '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    "forensics": '<circle cx="10.5" cy="10.5" r="6.5"/><path d="m15.5 15.5 5.5 5.5M8 10.5h5M10.5 8v5"/>',
    "vault": '<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/><circle cx="12" cy="15.5" r="1.2"/>',
    "network": '<circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="m11 7.2-5 9.6M13 7.2l5 9.6M7.5 19h9"/>',
    "cases": '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
    "reports": '<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4M9 12h6M9 16h6"/>',
    "audit": '<path d="M4 6h16M4 12h16M4 18h10"/><path d="m16 17 2 2 3-4"/>',
    "users": '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.6-3.6 3.3-5.5 6.5-5.5s5.9 1.9 6.5 5.5"/><path d="M16 4.6a3.5 3.5 0 0 1 0 6.8M18 14.8c2 .6 3.2 2.4 3.5 5.2"/>',
    "settings": '<path d="M4 7h10M18 7h2M4 17h2M10 17h10"/><circle cx="16" cy="7" r="2"/><circle cx="8" cy="17" r="2"/>',
    "shield": '<path d="M12 3 4 6v6c0 4.5 3.2 7.8 8 9 4.8-1.2 8-4.5 8-9V6z"/><path d="m9 12 2 2 4-4"/>',
    "logout": '<path d="M9 4H5a1 1 0 0 0-1 1v14a1 1 0 0 0 1 1h4M16 8l4 4-4 4M20 12H9"/>',
    "menu": '<path d="M4 6h16M4 12h16M4 18h16"/>',
    "key": '<circle cx="8" cy="15" r="4"/><path d="m11 12 9-9M16 7l3 3"/>',
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "pulse": '<path d="M3 12h4l2-6 4 12 2-6h6"/>',
    "threat": '<path d="M12 3 3 19h18z"/><circle cx="12" cy="14" r="2.2"/><path d="M12 8v1.5"/>',
    "timeline": '<path d="M5 4v16"/><circle cx="5" cy="7" r="1.8"/><circle cx="5" cy="14" r="1.8"/><path d="M10 7h10M10 14h7M10 19h10"/>',
    "bell": '<path d="M6 17V11a6 6 0 0 1 12 0v6l1.5 2h-15z"/><path d="M10 21a2 2 0 0 0 4 0"/>',
    "search": '<circle cx="10.5" cy="10.5" r="6.5"/><path d="m15.5 15.5 5.5 5.5"/>',
    "backup": '<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/>',
    "download": '<path d="M12 4v11M7 11l5 5 5-5M5 20h14"/>',
    "alert": '<path d="M12 3 2 20h20z"/><path d="M12 10v4M12 17.5v.01"/>',
}


@register.simple_tag
def icon(name: str, css_class: str = "") -> str:
    """Render an inline SVG icon: ``{% icon "dashboard" %}``."""
    body = _ICONS.get(name, _ICONS["pulse"])
    return format_html(
        '<svg class="icon {}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" '
        'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">{}</svg>',
        css_class,
        mark_safe(body),
    )


@register.inclusion_tag("core/partials/chart_table.html")
def chart_table(chart: dict) -> dict:
    """The accessible data table that sits behind every chart."""
    from core.charts import table_rows

    return table_rows(chart)


@register.filter
def highlight(text, query):
    """HTML-escape ``text`` and wrap case-insensitive matches of ``query`` in <mark>. Safe against injection."""
    import re

    from django.utils.html import escape

    safe_text = escape(str(text))
    needle = escape(str(query or "").strip())
    if not needle:
        return mark_safe(safe_text)
    return mark_safe(re.sub(f"({re.escape(needle)})", r'<mark class="hit">\1</mark>', safe_text, flags=re.IGNORECASE))
