"""The module catalog that populates the dashboard's module overview."""

from __future__ import annotations

from django.db import connections

CATALOG = [
    ("scanner", "Vulnerability Scanner", "Check authorized sites for missing security headers, weak cookies and TLS problems.", "scanner", 2),
    ("scan-history", "Scan History", "Review and compare earlier scans and their findings.", "history", 2),
    ("forensics", "Digital Forensics", "Hash evidence, extract metadata and detect mismatched file types.", "forensics", 3),
    ("evidence-vault", "Evidence Vault", "Keep original evidence preserved, with integrity checks and a custody trail.", "vault", 3),
    ("network", "Network Analysis", "Import Nmap XML and PCAP files and flag risky exposed services.", "network", 4),
    ("cases", "Investigation Cases", "Track incidents, findings, notes and remediation in one place.", "cases", 5),
    ("reports", "Reports", "Export scans, evidence and cases as HTML, JSON and PDF.", "reports", 5),
    ("audit", "Audit Logs", "An append-only record of sign-ins and administrative actions.", "audit", 1),
    ("threat-intel", "Threat Intelligence", "Record reported threats, affected assets and status, and link them to cases.", "threat", 6),
    ("case-timeline", "Case Timeline", "One chronological view of case activity, with status, priority and assignment history.", "timeline", 6),
    ("notifications", "Notifications", "Case assignments, updates, new evidence and generated reports.", "bell", 6),
    ("search", "Global Search", "Search cases, scans, evidence, network data, threats and reports at once.", "search", 6),
    ("activity", "System Activity", "Monitor sign-ins, administrative changes and investigation activity.", "pulse", 6),
    ("backups", "Backup and Recovery", "Back up and validate the database; stage a restore without overwriting it.", "backup", 6),
]


def ensure_modules(using: str = "default") -> None:
    """Create missing Module rows and refresh descriptive fields (idempotent)."""
    from .models import Module

    if Module._meta.db_table not in connections[using].introspection.table_names():
        return  # core migrations have not been applied to this database yet

    for position, (slug, name, summary, icon, phase) in enumerate(CATALOG, start=1):
        Module.objects.using(using).update_or_create(
            slug=slug,
            defaults={"name": name, "summary": summary, "icon": icon, "phase": phase, "position": position},
        )
