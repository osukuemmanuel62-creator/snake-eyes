"""Adds the Phase 7 hooks to an existing Snake Eyes project. Safe to run more than once.

Run from the project root (the folder with manage.py):    python scripts\\apply_phase7.py

It appends one line to snakeeyes/settings.py and one line to snakeeyes/urls.py. Before touching a file it saves a copy
next to it (settings.py.phase6.bak, urls.py.phase6.bak). It never reads or prints secrets and never touches the database.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SETTINGS = ROOT / "snakeeyes" / "settings.py"
URLS = ROOT / "snakeeyes" / "urls.py"

SETTINGS_MARK = "registration.settings_phase7"
SETTINGS_BLOCK = (
    "\n\n# Phase 7: public registration, email verification and email settings (values come from environment variables).\n"
    "from registration.settings_phase7 import apply as _apply_phase7; _apply_phase7(globals())  # noqa: E402\n"
)
URLS_MARK = "registration.urls"
URLS_BLOCK = (
    "\n# Phase 7: public registration (adds /accounts/register/... and the administrator deactivate action).\n"
    'urlpatterns += [path("accounts/", include("registration.urls"))]\n'
)


def patch(path: Path, mark: str, block: str, needs: list[str]) -> str:
    if not path.is_file():
        return f"MISSING   {path} (is this the project root?)"
    text = path.read_text(encoding="utf-8")
    if mark in text:
        return f"unchanged {path.relative_to(ROOT)} (already patched)"
    for needle in needs:
        if needle not in text:
            return f"STOPPED   {path.relative_to(ROOT)} does not contain {needle!r}; add the Phase 7 lines by hand (see INTEGRATION.md)"
    backup = path.with_name(path.name + ".phase6.bak")
    if not backup.exists():
        shutil.copy2(path, backup)
    if not text.endswith("\n"):
        text += "\n"
    path.write_text(text + block, encoding="utf-8")
    return f"patched   {path.relative_to(ROOT)} (backup: {backup.name})"


def main() -> int:
    results = [
        patch(SETTINGS, SETTINGS_MARK, SETTINGS_BLOCK, ["INSTALLED_APPS"]),
        patch(URLS, URLS_MARK, URLS_BLOCK, ["urlpatterns", "include", "path"]),
    ]
    print("\n".join(results))
    return 1 if any(r.startswith(("MISSING", "STOPPED")) for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
