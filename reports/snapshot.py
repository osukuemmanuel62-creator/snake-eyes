"""Tamper-evident report snapshots (pure Python, no Django).

A generated report stores the data it was built from plus a SHA-256 of that data's canonical
JSON. Later, ``verify`` recomputes the hash: any change to the stored snapshot is detected.
Only JSON-native values are allowed, so what is hashed is exactly what is stored.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any


class SnapshotError(ValueError):
    """The data cannot be stored as a report snapshot."""


def normalize(data: Any) -> Any:
    """Round-trip through JSON so the value contains only JSON-native types.

    Raises SnapshotError for anything JSON cannot represent exactly (sets, datetimes, NaN ...).
    """
    try:
        return json.loads(json.dumps(data, allow_nan=False, ensure_ascii=True))
    except (TypeError, ValueError):
        raise SnapshotError("The report contains a value that cannot be stored safely.") from None


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def digest(data: Any) -> str:
    return hashlib.sha256(canonical_json(data).encode("ascii")).hexdigest()


def verify(data: Any, expected_sha256: str) -> bool:
    try:
        return digest(data) == expected_sha256
    except (TypeError, ValueError):
        return False
