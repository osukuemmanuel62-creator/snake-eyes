#!/usr/bin/env python3
"""Create a local .env file from .env.example with a freshly generated secret key.

Usage (from the folder that contains manage.py):
    python scripts/make_env.py            # create .env if it does not exist
    python scripts/make_env.py --force    # overwrite an existing .env
Uses only the Python standard library, so it works before Django is installed.
"""

from __future__ import annotations

import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / ".env.example"
TARGET = ROOT / ".env"


def main() -> int:
    if TARGET.exists() and "--force" not in sys.argv:
        print(".env already exists - leaving it untouched. Use --force to replace it.")
        return 0
    if not EXAMPLE.is_file():
        print("Cannot find .env.example next to manage.py.", file=sys.stderr)
        return 1

    key = secrets.token_urlsafe(64)
    lines = []
    for line in EXAMPLE.read_text(encoding="utf-8").splitlines():
        if line.startswith("DJANGO_SECRET_KEY="):
            line = f"DJANGO_SECRET_KEY={key}"
        lines.append(line)
    TARGET.write_text("\n".join(lines) + "\n", encoding="utf-8")
    TARGET.chmod(0o600)  # only your user can read it
    print("Created .env with a new DJANGO_SECRET_KEY (permissions set to 600).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
