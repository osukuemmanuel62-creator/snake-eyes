"""Compare two scans of the same (or different) targets."""

from __future__ import annotations

from .models import Scan


def compare_scans(old: Scan, new: Scan) -> dict:
    old_findings = {f.key: f for f in old.findings.all()}
    new_findings = {f.key: f for f in new.findings.all()}

    added = [new_findings[k] for k in new_findings.keys() - old_findings.keys()]
    resolved = [old_findings[k] for k in old_findings.keys() - new_findings.keys()]
    changed, unchanged = [], []
    for key in old_findings.keys() & new_findings.keys():
        before, after = old_findings[key], new_findings[key]
        (changed if before.severity != after.severity else unchanged).append((before, after))

    def by_severity(items, index=None):
        return sorted(items, key=lambda i: (-(i if index is None else i[index]).severity, (i if index is None else i[index]).key))

    return {
        "added": by_severity(added),
        "resolved": by_severity(resolved),
        "changed": by_severity(changed, 1),
        "unchanged": by_severity(unchanged, 1),
        "same_host": old.host == new.host,
    }
