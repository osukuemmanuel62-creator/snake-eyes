"""Unit tests for backup validation (no Django needed: standard library only)."""

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from backups import validate
from backups.tests.support import make_db

REQUIRED = ("django_migrations", "accounts_user", "audit_auditevent")
KNOWN = {("accounts", "0001_initial"), ("audit", "0001_initial")}


class ValidateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def check(self, path, **kw):
        return validate.validate_sqlite_backup(path, required_tables=REQUIRED, user_table="accounts_user", known_migrations=KNOWN, **kw)

    def test_good_backup_is_valid(self):
        p = self.dir / "good.sqlite3"
        make_db(p)
        r = self.check(p)
        self.assertTrue(r.ok, r.errors)
        self.assertEqual((r.info["user_count"], r.info["migration_count"]), (1, 2))
        self.assertEqual(r.warnings, [])

    def test_missing_file(self):
        self.assertIn("does not exist", self.check(self.dir / "nope").errors[0])

    def test_empty_file(self):
        p = self.dir / "empty"
        p.write_bytes(b"")
        self.assertFalse(self.check(p).ok)
        self.assertIn("empty", self.check(p).errors[0])

    def test_not_a_sqlite_file(self):
        p = self.dir / "text.sqlite3"
        p.write_text("hello, this is not a database " * 20)
        r = self.check(p)
        self.assertFalse(r.ok)
        self.assertIn("not a SQLite", r.errors[0])

    def test_corrupt_database_is_rejected(self):
        p = self.dir / "bad.sqlite3"
        make_db(p)
        data = bytearray(p.read_bytes())
        for i in range(100, len(data)):  # keep the 100-byte header valid, destroy the pages
            data[i] = 0xFF
        p.write_bytes(bytes(data))
        r = self.check(p)
        self.assertFalse(r.ok)

    def test_missing_required_tables(self):
        p = self.dir / "partial.sqlite3"
        make_db(p, tables=("django_migrations",))
        r = self.check(p)
        self.assertFalse(r.ok)
        self.assertIn("Missing tables", r.errors[0])

    def test_foreign_sqlite_database_is_rejected(self):
        p = self.dir / "other.sqlite3"
        conn = sqlite3.connect(p)
        conn.execute("CREATE TABLE notes (id INTEGER)")
        conn.commit()
        conn.close()
        self.assertFalse(self.check(p).ok)

    def test_no_users_is_rejected(self):
        p = self.dir / "nousers.sqlite3"
        make_db(p, users=0)
        r = self.check(p)
        self.assertFalse(r.ok)
        self.assertIn("no user accounts", r.errors[0])

    def test_unknown_migration_means_newer_version(self):
        p = self.dir / "newer.sqlite3"
        make_db(p, migrations=KNOWN | {("accounts", "0099_future")})
        r = self.check(p)
        self.assertFalse(r.ok)
        self.assertIn("newer version", r.errors[0])

    def test_missing_migration_is_only_a_warning(self):
        p = self.dir / "older.sqlite3"
        make_db(p, migrations={("accounts", "0001_initial")})
        r = self.check(p)
        self.assertTrue(r.ok)
        self.assertIn("migrate", r.warnings[0])

    def test_size_limit(self):
        p = self.dir / "big.sqlite3"
        make_db(p)
        r = self.check(p, max_bytes=100)
        self.assertFalse(r.ok)
        self.assertIn("larger", r.errors[0])

    @unittest.skipIf(os.name == "nt", "symlinks need extra privileges on Windows")
    def test_symlink_is_rejected(self):
        real = self.dir / "real.sqlite3"
        make_db(real)
        link = self.dir / "link.sqlite3"
        link.symlink_to(real)
        self.assertIn("symbolic link", self.check(link).errors[0])

    def test_validation_does_not_modify_the_file(self):
        p = self.dir / "keep.sqlite3"
        make_db(p)
        before = validate.sha256_of(p)
        self.check(p)
        self.assertEqual(validate.sha256_of(p), before)

    def test_sha256_matches_hashlib(self):
        import hashlib
        p = self.dir / "h.bin"
        p.write_bytes(b"abc" * 1000)
        self.assertEqual(validate.sha256_of(p, chunk=7), hashlib.sha256(b"abc" * 1000).hexdigest())


if __name__ == "__main__":
    unittest.main()
