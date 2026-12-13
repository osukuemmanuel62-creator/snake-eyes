"""Phase 6 audit actions and the categories used by System Activity monitoring.

The new actions are plain strings (not added to ``AuditAction``) so that Phase 6 does not change the
existing audit model or require a migration on it. ``AuditEvent.action`` stores any string up to 40 characters.
"""

from __future__ import annotations


class Phase6Action:
    THREAT_CREATED = "threat.created"
    THREAT_UPDATED = "threat.updated"
    BACKUP_CREATED = "backup.created"
    BACKUP_UPLOADED = "backup.uploaded"
    BACKUP_VALIDATED = "backup.validated"
    BACKUP_DOWNLOADED = "backup.downloaded"
    BACKUP_RESTORE_STAGED = "backup.restore_staged"
    BACKUP_DELETED = "backup.deleted"
    BACKUP_REJECTED = "backup.rejected"


LABELS = {
    Phase6Action.THREAT_CREATED: "Threat recorded",
    Phase6Action.THREAT_UPDATED: "Threat updated",
    Phase6Action.BACKUP_CREATED: "Database backup created",
    Phase6Action.BACKUP_UPLOADED: "Backup file uploaded",
    Phase6Action.BACKUP_VALIDATED: "Backup validated",
    Phase6Action.BACKUP_DOWNLOADED: "Backup downloaded",
    Phase6Action.BACKUP_RESTORE_STAGED: "Restore copy prepared",
    Phase6Action.BACKUP_DELETED: "Backup file deleted",
    Phase6Action.BACKUP_REJECTED: "Backup file rejected",
}

DANGER = {Phase6Action.BACKUP_REJECTED, Phase6Action.BACKUP_DELETED, Phase6Action.BACKUP_RESTORE_STAGED}

# (key, label, action prefixes). The first matching prefix wins.
CATEGORIES = [
    ("auth", "Sign-in and sign-out", ("auth.",)),
    ("admin", "Administrative changes", ("user.", "target.", "backup.")),
    ("case", "Case management", ("case.",)),
    ("report", "Reports", ("report.",)),
    ("evidence", "Evidence management", ("evidence.",)),
    ("threat", "Threat intelligence", ("threat.",)),
    ("scan", "Scanning", ("scan.",)),
    ("network", "Network analysis", ("network.",)),
]
CATEGORY_LABELS = {key: label for key, label, _ in CATEGORIES}


def category_of(action: str) -> str:
    for key, _label, prefixes in CATEGORIES:
        if action.startswith(prefixes):
            return key
    return "other"


def actions_in(category: str, known_actions) -> list[str]:
    """Every known action string belonging to ``category``."""
    prefixes = next((p for key, _l, p in CATEGORIES if key == category), ())
    return [a for a in known_actions if a.startswith(prefixes)] if prefixes else []


def label_for(action: str, base_labels: dict | None = None) -> str:
    return LABELS.get(action) or (base_labels or {}).get(action) or action
