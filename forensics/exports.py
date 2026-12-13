"""Evidence inventory and integrity reports (real saved data only)."""

from __future__ import annotations

import csv
import io
import json

from django.conf import settings
from django.utils import timezone

from . import services
from .models import EvidenceItem

TIMESTAMP_DISCLAIMER = (
    "File timestamps and other metadata can be changed by acquisition, copying or upload. "
    "The timestamps shown here describe the stored copy and the upload event; they do not prove when the "
    "original file was created or modified. Only the SHA-256 hash and the custody log are authoritative for integrity."
)

INVENTORY_COLUMNS = [
    "evidence_id", "original_filename", "size_bytes", "sha256", "md5", "detected_type", "extension_mismatch",
    "risk_level", "integrity_status", "last_verified_at", "case_reference", "uploaded_by", "uploaded_at",
]


def csv_safe(value) -> str:
    """Neutralise spreadsheet formula injection (cells starting with = + - @ tab or CR)."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def _row(item: EvidenceItem) -> dict:
    return {
        "evidence_id": item.evidence_id,
        "original_filename": item.original_filename,
        "size_bytes": item.size,
        "sha256": item.sha256,
        "md5": item.md5,
        "detected_type": f"{item.detected_label} ({item.detected_mime})",
        "extension_mismatch": item.extension_mismatch,
        "risk_level": item.risk_level,
        "integrity_status": item.get_integrity_status_display(),
        "last_verified_at": item.last_verified_at.isoformat() if item.last_verified_at else "",
        "case_reference": item.case_reference,
        "uploaded_by": item.uploaded_by_label,
        "uploaded_at": item.uploaded_at.isoformat(),
    }


def inventory_rows(queryset) -> list[dict]:
    return [_row(i) for i in queryset]


def inventory_csv(queryset) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    writer.writerow(INVENTORY_COLUMNS)
    for row in inventory_rows(queryset):
        writer.writerow([csv_safe(row[c]) for c in INVENTORY_COLUMNS])
    return buffer.getvalue()


def inventory_json(queryset) -> str:
    data = {
        "generator": f"{settings.APP_NAME} {settings.APP_VERSION}",
        "generated_at": timezone.now().isoformat(),
        "note": TIMESTAMP_DISCLAIMER,
        "items": inventory_rows(queryset),
    }
    return json.dumps(data, indent=2, ensure_ascii=False)


def integrity_report(queryset) -> dict:
    items = list(queryset)
    rows = []
    summary = {"Verified": 0, "Not yet verified": 0, "Failed": 0}
    for item in items:
        chain_ok, bad, events = services.chain_status(item)
        row = _row(item) | {"custody_events": events, "custody_chain_intact": chain_ok}
        rows.append(row)
        if item.integrity_status == "verified":
            summary["Verified"] += 1
        elif item.integrity_status == "unverified":
            summary["Not yet verified"] += 1
        else:
            summary["Failed"] += 1
    return {
        "generator": f"{settings.APP_NAME} {settings.APP_VERSION}",
        "generated_at": timezone.now().isoformat(),
        "note": TIMESTAMP_DISCLAIMER,
        "summary": summary,
        "total": len(rows),
        "items": rows,
    }


def item_report(item: EvidenceItem) -> dict:
    chain_ok, bad, events = services.chain_status(item)
    return {
        "generator": f"{settings.APP_NAME} {settings.APP_VERSION}",
        "generated_at": timezone.now().isoformat(),
        "note": TIMESTAMP_DISCLAIMER,
        "item": _row(item) | {
            "description": item.description,
            "case_reference": item.case_reference,
            "source_note": item.source_note,
            "claimed_mime": item.claimed_mime,
            "entropy": item.entropy,
            "flags": item.flags,
            "metadata": item.extra_metadata,
            "mismatch_detail": item.mismatch_detail,
            "stored_copy_mtime": item.stored_mtime.isoformat() if item.stored_mtime else None,
            "last_verified_by": item.last_verified_by_label,
        },
        "custody_chain": {"intact": chain_ok, "events": events, "first_bad_event": bad},
        "custody_log": [
            {"timestamp": e.timestamp.isoformat(), "actor": e.actor_label, "action": e.get_action_display(),
             "detail": e.detail, "ip": e.ip_address, "entry_hash": e.entry_hash}
            for e in item.custody_events.all()
        ],
        "notes": [{"author": n.author_label, "created_at": n.created_at.isoformat(), "body": n.body} for n in item.notes.all()],
    }
