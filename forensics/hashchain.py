"""Tamper-evident hash chain for the chain-of-custody log (standard library only).

Every custody event stores the hash of the event before it. Changing, removing or
re-ordering an earlier event changes every later hash, so ``verify_chain`` can detect
it. This detects tampering; it does not prevent someone with database access from
rewriting the whole chain, so keep database backups and restrict direct access.
"""

from __future__ import annotations

import hashlib
import json
from typing import Iterable, Mapping

GENESIS = "0" * 64


def entry_hash(previous_hash: str, fields: Mapping[str, str]) -> str:
    canonical = json.dumps(dict(fields), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(f"{previous_hash}\n{canonical}".encode("ascii")).hexdigest()


def verify_chain(entries: Iterable[Mapping[str, object]]) -> tuple[bool, int | None]:
    """Check entries in order. Each needs ``fields``, ``prev_hash`` and ``entry_hash``.

    Returns (True, None) if intact, otherwise (False, index_of_first_bad_entry).
    """
    previous = GENESIS
    for index, entry in enumerate(entries):
        if entry["prev_hash"] != previous:
            return False, index
        if entry_hash(previous, entry["fields"]) != entry["entry_hash"]:
            return False, index
        previous = entry["entry_hash"]
    return True, None
