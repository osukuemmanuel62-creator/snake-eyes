
"""Standalone verifier for Snake Eyes report snapshots."""

from __future__ import annotations

import json
import sys
from pathlib import Path


# Make the project root importable when this script is run directly.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from reports.snapshot import verify


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: python verify_report.py <report.json>")
        return 2

    try:
        report_path = Path(sys.argv[1])
        document = json.loads(report_path.read_text(encoding="utf-8"))

        if not isinstance(document, dict):
            raise ValueError("Report must be a JSON object.")

        data = document["data"]
        expected_hash = document["sha256_of_data"]

        if not isinstance(expected_hash, str):
            raise ValueError("Invalid report hash.")

    except (OSError, UnicodeError, json.JSONDecodeError, KeyError, ValueError):
        print("Invalid report or unreadable input.")
        return 2

    if verify(data, expected_hash):
        print("Report integrity verified.")
        return 0

    print("Report integrity check failed.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
