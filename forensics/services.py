"""Evidence workflows: ingest, verify, annotate, download logging and exports' data.

Rules enforced here:
* The original is stored once, hashed while written and re-hashed after storage.
* Analysis runs on a temporary working copy.
* Every action on an item appends a hash-chained custody event AND a global audit event.
* Items are never deleted and their recorded hashes are never changed.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone as dt_timezone
from functools import lru_cache

from django.conf import settings
from django.db import transaction
from django.db.models import F
from django.utils import timezone

from audit import services as audit
from audit.models import AuditAction

from . import hashchain
from .metadata import analyze_file, sanitize_filename
from .models import CustodyAction, CustodyEvent, EvidenceItem, EvidenceNote, IntegrityStatus
from .storage import EvidenceStore, StoredFileMissing, UploadTooLarge

logger = logging.getLogger("snakeeyes.forensics")


def format_limit(num_bytes: int) -> str:
    """'100 MB' for large limits, '1 KB' for tiny ones (used in messages)."""
    if num_bytes >= 1024 * 1024:
        return f"{num_bytes // (1024 * 1024)} MB"
    return f"{max(1, num_bytes // 1024)} KB"


class EvidenceRejected(Exception):
    """An upload was refused. The message is safe to show to users."""


@lru_cache(maxsize=4)
def _store_for(root: str) -> EvidenceStore:
    return EvidenceStore(root)


def get_store() -> EvidenceStore:
    return _store_for(str(settings.EVIDENCE_ROOT))


# ---- custody log ------------------------------------------------------------
def record_custody(item: EvidenceItem, action: str, *, request=None, actor=None, detail: str = "") -> CustodyEvent:
    """Append one hash-chained custody event (serialised per item)."""
    if actor is None and request is not None:
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            actor = user
    with transaction.atomic():
        locked = EvidenceItem.objects.select_for_update().get(pk=item.pk)
        last = locked.custody_events.order_by("-id").first()
        previous = last.entry_hash if last else hashchain.GENESIS
        timestamp = timezone.now()
        label = (actor.get_username() if actor is not None else "system")[:150]
        detail = str(detail)[:1000]
        ip = audit.client_ip(request)
        fields = CustodyEvent.hash_fields(locked.evidence_id, timestamp, label, action, detail, ip)
        return CustodyEvent.objects.create(
            evidence=locked,
            timestamp=timestamp,
            actor=actor,
            actor_label=label,
            action=action,
            detail=detail,
            ip_address=ip,
            prev_hash=previous,
            entry_hash=hashchain.entry_hash(previous, fields),
        )


def chain_status(item: EvidenceItem) -> tuple[bool, int | None, int]:
    """Return (intact, index_of_first_bad_event, number_of_events)."""
    events = list(item.custody_events.select_related("evidence").order_by("id"))
    entries = [{"fields": e.fields_for_hash(), "prev_hash": e.prev_hash, "entry_hash": e.entry_hash} for e in events]
    ok, bad = hashchain.verify_chain(entries)
    return ok, bad, len(events)


# ---- ingest -----------------------------------------------------------------
def ingest_upload(user, uploaded, *, description: str = "", source_note: str = "", case_reference: str = "", request=None) -> EvidenceItem:
    store = get_store()
    display_name = sanitize_filename(uploaded.name)
    max_bytes = settings.EVIDENCE_MAX_UPLOAD_BYTES

    try:
        stored = store.save(uploaded.chunks(), max_bytes)
    except UploadTooLarge:
        raise EvidenceRejected(f"The file is larger than the {format_limit(max_bytes)} limit.") from None

    try:
        if stored.size == 0:
            raise EvidenceRejected("The file is empty.")

        # Write verification: re-read the stored file and compare with the hash taken while writing.
        sha256, md5, size = store.hash_original(stored.stored_name)
        if (sha256, md5, size) != (stored.sha256, stored.md5, stored.size):
            logger.error("Post-write verification failed for a new upload")
            raise EvidenceRejected("The file could not be stored reliably (verification failed). Nothing was saved.")

        with store.working_copy(stored.stored_name) as copy:
            analysis = analyze_file(copy, display_name, getattr(uploaded, "content_type", "") or "")
        mtime = datetime.fromtimestamp(store.stat_original(stored.stored_name).st_mtime, tz=dt_timezone.utc)

        now = timezone.now()
        with transaction.atomic():
            item = EvidenceItem.objects.create(
                stored_name=stored.stored_name,
                original_filename=display_name,
                extension=analysis.extension,
                size=stored.size,
                sha256=stored.sha256,
                md5=stored.md5,
                claimed_mime=(getattr(uploaded, "content_type", "") or "")[:100],
                detected_mime=analysis.detection.mime,
                detected_label=analysis.detection.label,
                detected_kind=analysis.detection.kind,
                extension_mismatch=analysis.mismatch.is_mismatch,
                mismatch_severity=analysis.mismatch.severity,
                mismatch_detail=analysis.mismatch.message[:300],
                risk_level=analysis.risk_level,
                flags=analysis.flags,
                extra_metadata=analysis.extra,
                entropy=analysis.entropy,
                stored_mtime=mtime,
                description=description[:300],
                source_note=source_note[:2000],
                case_reference=case_reference[:100],
                uploaded_by=user,
                uploaded_by_label=user.get_username(),
                uploaded_at=now,
                integrity_status=IntegrityStatus.VERIFIED,
                last_verified_at=now,
                last_verified_by_label="system (post-upload check)",
            )
            record_custody(item, CustodyAction.UPLOADED, request=request, actor=user,
                           detail=f"File '{display_name}' ({stored.size} bytes) stored. SHA-256 {stored.sha256}.")
            record_custody(item, CustodyAction.ANALYZED, request=request, actor=user,
                           detail=f"Detected {analysis.detection.label}; risk {analysis.risk_level}; {len(analysis.flags)} flag(s).")
            record_custody(item, CustodyAction.STORAGE_VERIFIED, request=request, actor=user,
                           detail="Stored file re-read; SHA-256 and size match the values taken while writing.")
    except BaseException:
        store.discard(stored.stored_name)  # roll back: no orphan files without a database record
        raise

    audit.record(AuditAction.EVIDENCE_UPLOADED, request=request, actor=user, target=item.evidence_id,
                 detail=f"{display_name}, {stored.size} bytes, risk {analysis.risk_level}")
    return item


# ---- integrity ---------------------------------------------------------------
@dataclass
class VerificationResult:
    ok: bool
    status: str
    message: str
    computed_sha256: str = ""


def verify_item(item: EvidenceItem, user=None, request=None) -> VerificationResult:
    """Recompute the hash of the stored original and compare it with the recorded one."""
    store = get_store()
    now = timezone.now()
    label = user.get_username() if user is not None else "system"
    try:
        sha256, md5, size = store.hash_original(item.stored_name)
    except StoredFileMissing:
        item.integrity_status = IntegrityStatus.MISSING
        item.last_verified_at, item.last_verified_by_label = now, label
        item.save(update_fields=["integrity_status", "last_verified_at", "last_verified_by_label"])
        record_custody(item, CustodyAction.FILE_MISSING, request=request, actor=user, detail="The stored original could not be found.")
        audit.record(AuditAction.EVIDENCE_INTEGRITY_FAILED, request=request, actor=user, target=item.evidence_id, detail="stored file missing")
        return VerificationResult(False, IntegrityStatus.MISSING, "The stored file is missing.")

    ok = sha256 == item.sha256 and size == item.size and (not item.md5 or md5 == item.md5)
    item.integrity_status = IntegrityStatus.VERIFIED if ok else IntegrityStatus.FAILED
    item.last_verified_at, item.last_verified_by_label = now, label
    item.save(update_fields=["integrity_status", "last_verified_at", "last_verified_by_label"])

    if ok:
        message = "SHA-256 recomputed and matches the recorded value."
        record_custody(item, CustodyAction.INTEGRITY_OK, request=request, actor=user, detail=f"{message} {sha256}")
        audit.record(AuditAction.EVIDENCE_VERIFIED, request=request, actor=user, target=item.evidence_id, detail="passed")
    else:
        message = "The file no longer matches its recorded hash."
        record_custody(item, CustodyAction.INTEGRITY_FAILED, request=request, actor=user,
                       detail=f"Recorded SHA-256 {item.sha256} ({item.size} bytes); computed {sha256} ({size} bytes).")
        audit.record(AuditAction.EVIDENCE_INTEGRITY_FAILED, request=request, actor=user, target=item.evidence_id,
                     detail="hash mismatch")
    return VerificationResult(ok, item.integrity_status, message, sha256)


def verify_all(user, request=None) -> dict:
    """Verify up to EVIDENCE_VERIFY_ALL_LIMIT items, least recently verified first."""
    limit = settings.EVIDENCE_VERIFY_ALL_LIMIT
    total = EvidenceItem.objects.count()
    items = list(EvidenceItem.objects.order_by(F("last_verified_at").asc(nulls_first=True), "id")[:limit])
    passed = failed = 0
    for item in items:
        if verify_item(item, user, request).ok:
            passed += 1
        else:
            failed += 1
    return {"checked": len(items), "passed": passed, "failed": failed, "remaining": max(0, total - len(items))}


# ---- notes, details, downloads ----------------------------------------------
def add_note(item: EvidenceItem, user, body: str, request=None) -> EvidenceNote:
    note = EvidenceNote.objects.create(evidence=item, author=user, author_label=user.get_username(), body=body[:2000])
    record_custody(item, CustodyAction.NOTE_ADDED, request=request, actor=user, detail=f"Note #{note.pk} added ({len(note.body)} characters).")
    audit.record(AuditAction.EVIDENCE_UPDATED, request=request, actor=user, target=item.evidence_id, detail=f"note #{note.pk} added")
    return note


def update_details(item: EvidenceItem, user, *, description: str, case_reference: str, request=None) -> bool:
    changes = []
    if case_reference != item.case_reference:
        changes.append(f"case reference '{item.case_reference}' -> '{case_reference}'")
    if description != item.description:
        changes.append("description changed")
    if not changes:
        return False
    item.description, item.case_reference = description, case_reference
    item.save(update_fields=["description", "case_reference"])
    detail = "; ".join(changes)
    record_custody(item, CustodyAction.DETAILS_UPDATED, request=request, actor=user, detail=detail)
    audit.record(AuditAction.EVIDENCE_UPDATED, request=request, actor=user, target=item.evidence_id, detail=detail)
    return True


def record_download(item: EvidenceItem, user, request=None) -> None:
    record_custody(item, CustodyAction.DOWNLOADED, request=request, actor=user,
                   detail=f"Original downloaded (recorded SHA-256 {item.sha256}).")
    audit.record(AuditAction.EVIDENCE_DOWNLOADED, request=request, actor=user, target=item.evidence_id)
