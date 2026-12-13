"""Integration tests: backup creation, validation, upload, download, delete and restore preparation."""

import hashlib
import sqlite3
import tempfile
from pathlib import Path
from unittest import mock

from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase, override_settings
from django.urls import reverse

from accounts.models import Role, User
from audit.models import AuditEvent
from backups import services, validate
from backups.models import BackupRecord, RestoreRecord
from backups.tests.support import make_db

PASSWORD = "Str0ng-Pass-Phrase!42"


def make_user(name, role):
    return User.objects.create_user(username=name, password=PASSWORD, role=role)


class BackupTestBase(TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        override = override_settings(BACKUP_ROOT=Path(self.tmp.name) / "backups")
        override.enable()
        self.addCleanup(override.disable)
        # The "live" database for these tests is a real SQLite file, read through the same code path as production.
        self.live = Path(self.tmp.name) / "live.sqlite3"
        make_db(self.live, usernames=["alice", "ivan", "rita"])
        patch = mock.patch.object(services, "live_db_path", return_value=self.live.resolve())
        patch.start()
        self.addCleanup(patch.stop)
        self.admin = make_user("alice", Role.ADMIN)
        self.investigator = make_user("ivan", Role.INVESTIGATOR)
        self.reviewer = make_user("rita", Role.REVIEWER)

    def backup(self, note="test"):
        return services.create_backup(self.admin, note)

    def files(self):
        return sorted(p.name for p in services.backup_root().glob("*.sqlite3"))


class CreateBackupTests(BackupTestBase):
    def test_backup_is_created_validated_and_recorded(self):
        record = self.backup("before upgrade")
        path = services.path_of(record)
        self.assertTrue(path.is_file())
        self.assertEqual(record.status, BackupRecord.Status.VALID)
        self.assertEqual(record.sha256, hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual((record.kind, record.note, record.created_by_label), ("created", "before upgrade", "alice"))
        self.assertTrue(record.validation["ok"])

    def test_backup_contains_the_live_data(self):
        record = self.backup()
        conn = sqlite3.connect(services.path_of(record))
        try:
            names = {r[0] for r in conn.execute("SELECT username FROM accounts_user")}
        finally:
            conn.close()
        self.assertEqual(names, {"alice", "ivan", "rita"})

    def test_file_name_is_server_generated_and_windows_safe(self):
        record = self.backup("../../evil name:with*chars")
        self.assertRegex(record.filename, r"^snakeeyes-\d{8}-\d{6}-[0-9a-f]{6}\.sqlite3$")
        self.assertEqual(self.files(), [record.filename])

    def test_creating_a_backup_is_audited(self):
        record = self.backup()
        self.assertTrue(AuditEvent.objects.filter(action="backup.created", target=record.backup_id, actor=self.admin).exists())

    def test_failed_validation_leaves_no_file_and_no_record(self):
        with mock.patch.object(services, "validate_file", return_value=validate.Validation(errors=["boom"])):
            with self.assertRaises(services.BackupError):
                self.backup()
        self.assertEqual((self.files(), list(services.backup_root().glob("*.part")), BackupRecord.objects.count()), ([], [], 0))

    def test_non_sqlite_database_is_refused_clearly(self):
        with mock.patch.object(services, "is_sqlite", return_value=False):
            with self.assertRaisesRegex(services.BackupError, "SQLite only"):
                self.backup()

    def test_management_command_creates_and_prunes(self):
        for _ in range(3):
            call_command("backup_db", "--note", "nightly", stdout=mock.MagicMock())
        self.assertEqual(BackupRecord.objects.exclude(status="deleted").count(), 3)
        call_command("backup_db", "--keep", "2", stdout=mock.MagicMock())
        self.assertEqual(BackupRecord.objects.exclude(status="deleted").count(), 2)
        self.assertEqual(len(self.files()), 2)
        self.assertEqual(BackupRecord.objects.filter(status="deleted").count(), 2)  # history is kept

    def test_command_reports_errors_cleanly(self):
        with mock.patch.object(services, "is_sqlite", return_value=False):
            with self.assertRaises(CommandError):
                call_command("backup_db", stdout=mock.MagicMock())

    def test_retention_never_removes_uploaded_backups(self):
        up = SimpleUploadedFile("x.sqlite3", services.path_of(self.backup()).read_bytes())
        services.register_upload(self.admin, up)
        self.backup()
        services.apply_retention(1)
        self.assertEqual(BackupRecord.objects.filter(kind="uploaded", status="valid").count(), 1)


class VerifyTests(BackupTestBase):
    def test_changed_file_is_detected(self):
        record = self.backup()
        with open(services.path_of(record), "ab") as handle:
            handle.write(b"tampered")
        services.verify(record, self.admin)
        record.refresh_from_db()
        self.assertEqual(record.status, "invalid")
        self.assertIn("changed", " ".join(record.validation["errors"]))

    def test_missing_file_is_detected(self):
        record = self.backup()
        services.path_of(record).unlink()
        services.verify(record, self.admin)
        record.refresh_from_db()
        self.assertEqual(record.status, "missing")

    def test_intact_file_stays_valid(self):
        record = self.backup()
        services.verify(record, self.admin)
        record.refresh_from_db()
        self.assertEqual(record.status, "valid")


class RestoreStagingTests(BackupTestBase):
    def test_stage_creates_a_separate_validated_copy_and_never_touches_the_live_database(self):
        live = self.live
        before = live.read_bytes()
        record = self.backup()
        restore = services.stage_restore(record, self.admin)
        staged = services.restore_root() / restore.staged_filename
        self.assertTrue(staged.is_file())
        self.assertEqual(validate.sha256_of(staged), record.sha256)
        self.assertEqual(live.read_bytes(), before)  # the "live" file is untouched
        self.assertNotEqual(staged.resolve(), live.resolve())
        self.assertTrue(AuditEvent.objects.filter(action="backup.restore_staged").exists())

    def test_invalid_backup_cannot_be_staged(self):
        record = self.backup()
        with open(services.path_of(record), "ab") as handle:
            handle.write(b"x")
        with self.assertRaises(services.BackupError):
            services.stage_restore(record, self.admin)
        self.assertEqual(RestoreRecord.objects.count(), 0)
        self.assertEqual(list(services.restore_root().glob("*")), [])

    def test_destination_equal_to_live_database_is_refused(self):
        record = self.backup()
        with mock.patch.object(services, "_new_name", return_value="clash.sqlite3"), \
                mock.patch.object(services, "live_db_path", return_value=(services.restore_root() / "clash.sqlite3").resolve()):
            with self.assertRaisesRegex(services.BackupError, "live database"):
                services.stage_restore(record, self.admin)

    def test_instructions_name_both_paths(self):
        record = self.backup()
        restore = services.stage_restore(record, self.admin)
        info = services.restore_instructions(restore)
        self.assertIn(restore.staged_filename, info["staged_path"])


class ViewAccessTests(BackupTestBase):
    URLS = ("backups:list", "backups:create", "backups:upload")

    def test_only_administrators_can_open_or_use_backups(self):
        record = self.backup()
        detail = [("backups:detail", [record.pk]), ("backups:download", [record.pk])]
        posts = [("backups:create", []), ("backups:upload", []), ("backups:verify", [record.pk]), ("backups:stage", [record.pk]), ("backups:delete", [record.pk])]
        for user in (self.investigator, self.reviewer):
            self.client.force_login(user)
            self.assertEqual(self.client.get(reverse("backups:list")).status_code, 403, user.role)
            for name, args in detail:
                self.assertEqual(self.client.get(reverse(name, args=args)).status_code, 403, (user.role, name))
            for name, args in posts:
                self.assertEqual(self.client.post(reverse(name, args=args), {}).status_code, 403, (user.role, name))
        self.assertEqual(BackupRecord.objects.count(), 1)

    def test_anonymous_users_are_sent_to_login(self):
        for name in ("backups:list", "backups:create"):
            r = self.client.get(reverse(name))
            self.assertEqual(r.status_code, 302)
            self.assertIn("/accounts/login/", r["Location"])

    def test_get_is_not_allowed_on_actions(self):
        self.client.force_login(self.admin)
        record = self.backup()
        for name, args in (("backups:create", []), ("backups:verify", [record.pk]), ("backups:stage", [record.pk]), ("backups:delete", [record.pk])):
            self.assertEqual(self.client.get(reverse(name, args=args)).status_code, 405)

    def test_admin_sees_list_and_empty_state(self):
        self.client.force_login(self.admin)
        r = self.client.get(reverse("backups:list"))
        self.assertContains(r, "No backups yet")
        self.assertContains(r, "No valid backup yet")
        self.backup()
        r = self.client.get(reverse("backups:list"))
        self.assertContains(r, "BK-")
        self.assertNotContains(r, "No backups yet")


class ViewActionTests(BackupTestBase):
    def setUp(self):
        super().setUp()
        self.client.force_login(self.admin)

    def test_create_via_view(self):
        r = self.client.post(reverse("backups:create"), {"note": "manual"})
        record = BackupRecord.objects.get()
        self.assertRedirects(r, reverse("backups:detail", args=[record.pk]))
        self.assertContains(self.client.get(reverse("backups:detail", args=[record.pk])), "SHA-256")

    def test_upload_valid_backup(self):
        data = services.path_of(self.backup()).read_bytes()
        r = self.client.post(reverse("backups:upload"), {"file": SimpleUploadedFile("my backup (1).sqlite3", data), "note": "from laptop"})
        record = BackupRecord.objects.get(kind="uploaded")
        self.assertRedirects(r, reverse("backups:detail", args=[record.pk]))
        self.assertNotIn("laptop", record.filename)  # user file names are never used on disk
        self.assertRegex(record.filename, r"^uploaded-")

    def test_upload_rejects_non_database_and_leaves_nothing(self):
        r = self.client.post(reverse("backups:upload"), {"file": SimpleUploadedFile("evil.sqlite3", b"MZ" + b"\x00" * 500)}, follow=True)
        self.assertContains(r, "rejected")
        self.assertEqual((BackupRecord.objects.count(), self.files(), list(services.backup_root().glob("*.part"))), (0, [], []))
        self.assertTrue(AuditEvent.objects.filter(action="backup.rejected").exists())

    def test_upload_rejects_empty_file(self):
        r = self.client.post(reverse("backups:upload"), {"file": SimpleUploadedFile("e.sqlite3", b"")}, follow=True)
        self.assertContains(r, "empty")
        self.assertEqual(BackupRecord.objects.count(), 0)

    def test_upload_rejects_database_from_another_application(self):
        other = Path(self.tmp.name) / "other.sqlite3"
        conn = sqlite3.connect(other)
        conn.execute("CREATE TABLE t (x)")
        conn.commit()
        conn.close()
        r = self.client.post(reverse("backups:upload"), {"file": SimpleUploadedFile("o.sqlite3", other.read_bytes())}, follow=True)
        self.assertContains(r, "does not look like a Snake Eyes database")
        self.assertEqual(BackupRecord.objects.count(), 0)

    @override_settings(BACKUP_MAX_UPLOAD_BYTES=1000)
    def test_upload_size_limit(self):
        data = services.path_of(self.backup()).read_bytes()
        self.assertGreater(len(data), 1000)
        r = self.client.post(reverse("backups:upload"), {"file": SimpleUploadedFile("big.sqlite3", data)}, follow=True)
        self.assertContains(r, "larger than the upload limit")
        self.assertEqual(BackupRecord.objects.filter(kind="uploaded").count(), 0)

    def test_download_returns_the_exact_file_as_an_attachment_and_is_audited(self):
        record = self.backup()
        r = self.client.get(reverse("backups:download", args=[record.pk]))
        body = b"".join(r.streaming_content)
        self.assertEqual(hashlib.sha256(body).hexdigest(), record.sha256)
        self.assertIn("attachment", r["Content-Disposition"])
        self.assertEqual(r["Cache-Control"], "no-store")
        self.assertTrue(AuditEvent.objects.filter(action="backup.downloaded").exists())

    def test_download_refuses_path_traversal_in_stored_name(self):
        record = self.backup()
        BackupRecord.objects.filter(pk=record.pk).update(filename="../../etc/passwd")
        self.assertEqual(self.client.get(reverse("backups:download", args=[record.pk])).status_code, 404)

    def test_stage_requires_the_confirmation_box(self):
        record = self.backup()
        r = self.client.post(reverse("backups:stage", args=[record.pk]), {}, follow=True)
        self.assertEqual(RestoreRecord.objects.count(), 0)
        self.assertContains(r, "required")
        r = self.client.post(reverse("backups:stage", args=[record.pk]), {"confirm": "on"}, follow=True)
        self.assertEqual(RestoreRecord.objects.count(), 1)
        self.assertContains(r, "Rename-Item")  # manual swap instructions are shown
        self.assertContains(r, "live database was not changed")

    def test_delete_needs_typed_confirmation(self):
        record = self.backup()
        self.client.post(reverse("backups:delete", args=[record.pk]), {"confirm_text": "delete"})
        self.assertTrue(services.path_of(record).is_file())
        r = self.client.post(reverse("backups:delete", args=[record.pk]), {"confirm_text": "DELETE"})
        self.assertRedirects(r, reverse("backups:list"))
        record.refresh_from_db()
        self.assertEqual(record.status, "deleted")
        self.assertEqual(self.files(), [])
        self.assertTrue(AuditEvent.objects.filter(action="backup.deleted").exists())

    def test_deleted_backup_cannot_be_downloaded(self):
        record = self.backup()
        self.client.post(reverse("backups:delete", args=[record.pk]), {"confirm_text": "DELETE"})
        self.assertEqual(self.client.get(reverse("backups:download", args=[record.pk])).status_code, 404)

    def test_verify_view_reports_tampering(self):
        record = self.backup()
        with open(services.path_of(record), "ab") as handle:
            handle.write(b"x")
        r = self.client.post(reverse("backups:verify", args=[record.pk]), follow=True)
        self.assertContains(r, "did not pass validation")
        self.assertContains(r, "has been changed")
