"""Validate a SQLite file before it is trusted as a Snake Eyes backup (standard library only; no Django).

The file is opened read-only and only fixed queries are run. Nothing in it is executed or imported.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

SQLITE_HEADER = b"SQLite format 3\x00"
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass
class Validation:
    ok: bool = False
    errors: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    info: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {"ok": self.ok, "errors": self.errors, "warnings": self.warnings, "info": self.info}


def sha256_of(path, chunk: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while block := handle.read(chunk):
            digest.update(block)
    return digest.hexdigest()


def _connect_readonly(path: Path) -> sqlite3.Connection:
    # as_uri() produces a correct file: URI on Windows (file:///C:/...) and on Linux.
    conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=5)
    conn.execute("PRAGMA trusted_schema = OFF")
    return conn


def validate_sqlite_backup(path, *, required_tables=(), user_table: str | None = None, known_migrations=None, max_bytes: int | None = None) -> Validation:
    """Check that ``path`` is an intact SQLite database that looks like a Snake Eyes database.

    ``known_migrations`` is a set of (app, name) pairs this installation knows. A backup that contains migrations
    this installation does not know is rejected (it comes from a newer version); one that lacks some is accepted
    with a warning (run ``migrate`` after restoring).
    """
    result = Validation()
    path = Path(path)
    try:
        if path.is_symlink():
            result.errors.append("The file is a symbolic link, which is not accepted.")
            return result
        if not path.is_file():
            result.errors.append("The file does not exist.")
            return result
        size = path.stat().st_size
        result.info["size_bytes"] = size
        if size == 0:
            result.errors.append("The file is empty.")
            return result
        if max_bytes is not None and size > max_bytes:
            result.errors.append("The file is larger than the allowed limit.")
            return result
        with open(path, "rb") as handle:
            if handle.read(16) != SQLITE_HEADER:
                result.errors.append("This is not a SQLite database file.")
                return result
        conn = _connect_readonly(path)
        try:
            check = conn.execute("PRAGMA integrity_check").fetchall()
            if [row[0] for row in check] != ["ok"]:
                result.errors.append("The database failed SQLite's integrity check, so it may be damaged.")
                return result
            tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            result.info["table_count"] = len(tables)
            missing = sorted(set(required_tables) - tables)
            if missing:
                result.errors.append("This does not look like a Snake Eyes database. Missing tables: " + ", ".join(missing))
                return result
            if user_table and _IDENT.match(user_table):
                users = conn.execute(f'SELECT COUNT(*) FROM "{user_table}"').fetchone()[0]
                result.info["user_count"] = users
                if users == 0:
                    result.errors.append("The backup contains no user accounts, so nobody could sign in after restoring it.")
                    return result
            if "django_migrations" in tables:
                applied = {(a, n) for a, n in conn.execute("SELECT app, name FROM django_migrations")}
                result.info["migration_count"] = len(applied)
                if known_migrations is not None:
                    unknown = sorted(applied - set(known_migrations))
                    absent = sorted(set(known_migrations) - applied)
                    if unknown:
                        result.errors.append(f"The backup contains {len(unknown)} migration(s) this version does not know ({unknown[0][0]}.{unknown[0][1]}...). "
                                             "It was probably made by a newer version of Snake Eyes.")
                        return result
                    if absent:
                        result.warnings.append(f"The backup is missing {len(absent)} migration(s) known to this version. Run `python manage.py migrate` after restoring it.")
        finally:
            conn.close()
    except sqlite3.DatabaseError:
        result.errors.append("The file could not be read as a database.")
        return result
    except OSError:
        result.errors.append("The file could not be opened.")
        return result
    result.ok = not result.errors
    return result
