"""Sidebar navigation, built per request from the module catalog and the user's role."""

from __future__ import annotations

from dataclasses import dataclass, field

from django.urls import reverse

from accounts.models import Role

# Module slug -> URL name. A module only becomes a link once its phase is
# released AND it has a route here. Everything else renders as a disabled item.
MODULE_ROUTES = {
    "scanner": "scanner:scan_new",
    "scan-history": "scanner:history",
    "forensics": "forensics:upload",
    "evidence-vault": "forensics:vault",
    "network": "network_analysis:home",
    "cases": "cases:list",
    "reports": "reports:home",
    "audit": "audit:list",
    "threat-intel": "threats:list",
    "case-timeline": "cases:timeline",
    "notifications": "notifications:list",
    "search": "search:home",
    "activity": "audit:activity",
    "backups": "backups:list",
}

ALL_ROLES = None
ADMIN_ONLY = (Role.ADMIN,)
AUDIT_ROLES = (Role.ADMIN, Role.INVESTIGATOR)

# (section, key, label, icon, route_or_None, module_slug_or_None, active_prefix, roles)
NAV_DEFINITION = [
    ("Overview", "dashboard", "Dashboard", "dashboard", "core:dashboard", None, "core:dashboard", ALL_ROLES),
    ("Overview", "notifications", "Notifications", "bell", None, "notifications", ("notifications:",), ALL_ROLES),
    ("Overview", "search", "Global Search", "search", None, "search", ("search:",), ALL_ROLES),
    ("Assess", "scanner", "Vulnerability Scanner", "scanner", None, "scanner", ("scanner:scan_new", "scanner:target"), ALL_ROLES),
    ("Assess", "scan-history", "Scan History", "history", None, "scan-history", ("scanner:history", "scanner:scan_detail", "scanner:compare", "scanner:report"), ALL_ROLES),
    ("Investigate", "forensics", "Digital Forensics", "forensics", None, "forensics", ("forensics:upload",), ALL_ROLES),
    ("Investigate", "evidence-vault", "Evidence Vault", "vault", None, "evidence-vault", ("forensics:vault", "forensics:item"), ALL_ROLES),
    ("Investigate", "network", "Network Analysis", "network", None, "network", ("network_analysis:",), ALL_ROLES),
    ("Investigate", "cases", "Investigation Cases", "cases", None, "cases", ("cases:list", "cases:create", "cases:detail"), ALL_ROLES),
    ("Investigate", "case-timeline", "Case Timeline", "timeline", None, "case-timeline", ("cases:timeline",), ALL_ROLES),
    ("Investigate", "threat-intel", "Threat Intelligence", "threat", None, "threat-intel", ("threats:",), ALL_ROLES),
    ("Output", "reports", "Reports", "reports", None, "reports", ("reports:",), ALL_ROLES),
    ("Output", "audit", "Audit Logs", "audit", None, "audit", ("audit:list",), AUDIT_ROLES),
    ("Administration", "users", "User Management", "users", "accounts:user_list", None, "accounts:user_", ADMIN_ONLY),
    ("Administration", "activity", "System Activity", "pulse", None, "activity", ("audit:activity",), ADMIN_ONLY),
    ("Administration", "backups", "Backup and Recovery", "backup", None, "backups", ("backups:",), ADMIN_ONLY),
    ("Administration", "settings", "Settings", "settings", "core:settings", None, "core:settings", ADMIN_ONLY),
]


@dataclass
class NavItem:
    key: str
    label: str
    icon: str
    url: str | None
    phase: int | None
    active: bool


@dataclass
class NavSection:
    title: str
    items: list[NavItem] = field(default_factory=list)


def module_url(slug: str) -> str | None:
    route = MODULE_ROUTES.get(slug)
    return reverse(route) if route else None


def module_allowed(slug: str, user) -> bool:
    """True if the user's role may open the module (per NAV_DEFINITION)."""
    for entry in NAV_DEFINITION:
        if entry[5] == slug:
            roles = entry[7]
            return roles is None or user.role in roles
    return True


def build_navigation(user, current_view_name: str, modules: dict) -> list[NavSection]:
    sections: dict[str, NavSection] = {}
    for section, key, label, icon, route, slug, prefix, roles in NAV_DEFINITION:
        if roles is not None and user.role not in roles:
            continue

        url, phase = None, None
        if route:
            url = reverse(route)
        elif slug:
            module = modules.get(slug)
            phase = module.phase if module else None
            if module is not None and module.is_live:
                url = module_url(slug)

        item = NavItem(
            key=key,
            label=label,
            icon=icon,
            url=url,
            phase=phase,
            active=bool(url) and current_view_name.startswith(prefix),
        )
        sections.setdefault(section, NavSection(section)).items.append(item)
    return list(sections.values())
