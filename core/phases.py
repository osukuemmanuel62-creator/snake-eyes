"""The build roadmap. Bump RELEASED_PHASE when a phase ships."""

from __future__ import annotations

RELEASED_PHASE = 6

PHASES = [
    (1, "Foundation", "Project structure, authentication, roles, navigation and dashboard."),
    (2, "Vulnerability scanner", "Authorized web scans with SSRF protection, findings and scan history."),
    (3, "Digital forensics", "Evidence upload, hashing, metadata extraction and integrity checks."),
    (4, "Network analysis", "Nmap XML and PCAP imports with transparent risk rules."),
    (5, "Cases and reports", "Investigation cases, audit reporting and HTML, JSON and PDF exports."),
    (6, "Security operations", "Advanced dashboard, threat intelligence, notifications, global search, PDF reports, activity monitoring and backups."),
]


def phase_status(number: int) -> str:
    """Return 'complete', 'next' or 'planned' for a phase number."""
    if number <= RELEASED_PHASE:
        return "complete"
    if number == RELEASED_PHASE + 1:
        return "next"
    return "planned"
