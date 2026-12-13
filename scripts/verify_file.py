#!/usr/bin/env python3
"""Independently verify a file against a SHA-256 hash from a Snake Eyes report.

    python scripts/verify_file.py suspect.img 3a7bd3e2...64hexchars...

Exit status 0 = match, 1 = MISMATCH, 2 = usage or read error. Standard library only,
so a recipient can run it without installing Snake Eyes (or use `sha256sum`).
"""

from __future__ import annotations

import hashlib
import sys


def sha256_of(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__)
        return 2
    path, expected = argv[1], argv[2].strip().lower()
    if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
        print("The expected value must be a 64-character hexadecimal SHA-256.", file=sys.stderr)
        return 2
    try:
        actual = sha256_of(path)
    except OSError as exc:
        print(f"Cannot read file: {exc.strerror}", file=sys.stderr)
        return 2
    print(f"expected: {expected}\nactual:   {actual}")
    if actual == expected:
        print("MATCH: the file is identical to the preserved evidence.")
        return 0
    print("MISMATCH: the file differs from the recorded evidence.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
