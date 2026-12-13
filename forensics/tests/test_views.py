"""Django integration tests for digital forensics (uploads, integrity, custody, exports, access)."""

import csv
import hashlib
import io
import json
import os
import shutil
import stat
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.test import Client, TestCase, override_settings
from django.urls import reverse

from accounts.models import Role, User
from audit.models import AuditAction, AuditEvent, AuditImmutableError
from forensics import services
from forensics.models import CustodyAction, CustodyEvent, EvidenceImmutableError, EvidenceItem, EvidenceNote, IntegrityStatus
from forensics.tests.test_core import PNG, pe_bytes

PASSWORD = "Str0ng-Pass-Phrase!42"
PDF = b"%PDF-1.7\nhello evidence\n"


def make_user(name, role):
    return User.objects.create_user(name, password=PASSWORD, role=role)


class EvidenceTestCase(TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self._tmp, True)
        override = override_settings(EVIDENCE_ROOT=Path(self._tmp) / "vault")
        override.enable()
        self.addCleanup(override.disable)
        self.admin = make_user("admin1", Role.ADMIN)
        self.investigator = make_user("inv1", Role.INVESTIGATOR)
        self.reviewer = make_user("rev1", Role.REVIEWER)

    @property
    def root(self) -> Path:
        return Path(self._tmp) / "vault"

    def upload_file(self, name="report.pdf", data=PDF, user=None, **extra):
        client = self.client
        if user:
            client.force_login(user)
        payload = {"confirm": "on", "description": "", "case_reference": "", "source_note": "", "file": SimpleUploadedFile(name, data), **extra}
        return client.post(reverse("forensics:upload"), payload)

    def ingest(self, name="report.pdf", data=PDF, user=None, **kw):
        return services.ingest_upload(user or self.investigator, SimpleUploadedFile(name, data), **kw)

    def stored_path(self, item) -> Path:
        return services.get_store().path_for(item.stored_name)

    def stored_files(self):
        originals = self.root / "originals"
        return [p for p in originals.rglob("*") if p.is_file()] if originals.exists() else []


class UploadTests(EvidenceTestCase):
    def test_upload_preserves_hashes_and_records_everything(self):
        resp = self.upload_file(user=self.investigator, description="Seized report", case_reference="CASE-2026-7")
        item = EvidenceItem.objects.get()
        self.assertRedirects(resp, reverse("forensics:item_detail", args=[item.pk]))
        self.assertEqual(item.sha256, hashlib.sha256(PDF).hexdigest())
        self.assertEqual(item.md5, hashlib.md5(PDF).hexdigest())
        self.assertEqual((item.size, item.detected_mime, item.original_filename), (len(PDF), "application/pdf", "report.pdf"))
        self.assertEqual((item.integrity_status, item.uploaded_by_label, item.case_reference), (IntegrityStatus.VERIFIED, "inv1", "CASE-2026-7"))
        self.assertTrue(item.evidence_id.startswith("EV-") and item.evidence_id.endswith(f"{item.pk:06d}"))
        self.assertEqual([e.action for e in item.custody_events.all()],
                         [CustodyAction.UPLOADED, CustodyAction.ANALYZED, CustodyAction.STORAGE_VERIFIED])
        self.assertEqual(services.chain_status(item), (True, None, 3))
        self.assertTrue(AuditEvent.objects.filter(action=AuditAction.EVIDENCE_UPLOADED, target=item.evidence_id).exists())

    def test_original_is_stored_read_only_with_random_name_outside_web_roots(self):
        item = self.ingest()
        path = self.stored_path(item)
        self.assertEqual(path.read_bytes(), PDF)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode) & 0o222, 0)
        self.assertNotIn("report", path.name)
        self.assertEqual(len(item.stored_name), 32)
        evidence_root = os.path.realpath(settings.EVIDENCE_ROOT)
        for served in [str(settings.STATIC_ROOT), *map(str, settings.STATICFILES_DIRS)]:
            self.assertFalse(evidence_root.startswith(os.path.realpath(served)))
        self.assertFalse(hasattr(settings, "MEDIA_ROOT") and settings.MEDIA_ROOT and evidence_root.startswith(os.path.realpath(settings.MEDIA_ROOT)))

    def test_confirmation_and_file_are_required(self):
        self.client.force_login(self.investigator)
        resp = self.client.post(reverse("forensics:upload"), {"file": SimpleUploadedFile("a.txt", b"x")})
        self.assertContains(resp, "Confirm that you are authorized")
        resp = self.client.post(reverse("forensics:upload"), {"confirm": "on"})
        self.assertContains(resp, "Choose a file to upload")
        self.assertEqual(EvidenceItem.objects.count(), 0)

    def test_reviewer_and_anonymous_cannot_upload(self):
        self.assertEqual(self.upload_file(user=self.reviewer).status_code, 403)
        anon = Client()
        resp = anon.post(reverse("forensics:upload"), {"file": SimpleUploadedFile("a.txt", b"x")})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual((EvidenceItem.objects.count(), self.stored_files()), (0, []))

    def test_upload_requires_csrf_token(self):
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.investigator)
        resp = strict.post(reverse("forensics:upload"), {"confirm": "on", "file": SimpleUploadedFile("a.txt", b"x")})
        self.assertEqual(resp.status_code, 403)

    def test_executable_disguised_as_image_is_flagged(self):
        self.upload_file("holiday.jpg", pe_bytes(), user=self.investigator)
        item = EvidenceItem.objects.get()
        self.assertEqual((item.extension_mismatch, item.mismatch_severity, item.risk_level), (True, "high", "high"))
        resp = self.client.get(reverse("forensics:item_detail", args=[item.pk]))
        self.assertContains(resp, "Extension does not match content")
        self.assertContains(self.client.get(reverse("forensics:vault"), {"mismatch": "1"}), "holiday.jpg")

    def test_empty_file_is_rejected_and_nothing_remains(self):
        resp = self.upload_file("empty.txt", b"", user=self.investigator)
        self.assertContains(resp, "file is empty")  # Django's own form check
        self.assertEqual((EvidenceItem.objects.count(), self.stored_files()), (0, []))
        with self.assertRaisesRegex(services.EvidenceRejected, "empty"):  # and the service refuses it too
            self.ingest("empty.txt", b"")
        self.assertEqual((EvidenceItem.objects.count(), self.stored_files()), (0, []))

    @override_settings(EVIDENCE_MAX_UPLOAD_BYTES=1000)
    def test_oversized_upload_is_refused_and_not_stored(self):
        resp = self.upload_file("big.bin", b"A" * 5000, user=self.investigator)
        self.assertContains(resp, "larger than the 1 KB limit")
        self.assertEqual((EvidenceItem.objects.count(), self.stored_files()), (0, []))

    @override_settings(EVIDENCE_MAX_UPLOAD_BYTES=1000)
    def test_service_enforces_limit_even_without_the_upload_handler(self):
        with self.assertRaises(services.EvidenceRejected):
            self.ingest("big.bin", b"A" * 5000)
        self.assertEqual((EvidenceItem.objects.count(), self.stored_files()), (0, []))

    def test_dangerous_file_names_are_neutralised(self):
        item = self.ingest("../../etc/passwd", b"root:x:0:0")
        self.assertEqual(item.original_filename, "passwd")
        self.assertTrue(str(self.stored_path(item)).startswith(str(self.root)))

    def test_analysis_runs_on_a_working_copy_that_is_removed(self):
        seen = {}
        real = services.analyze_file

        def spy(path, *a, **kw):
            seen["path"] = Path(path)
            seen["existed"] = Path(path).exists()
            return real(path, *a, **kw)

        with patch("forensics.services.analyze_file", side_effect=spy):
            item = self.ingest()
        self.assertTrue(seen["existed"])
        self.assertNotEqual(seen["path"], self.stored_path(item))
        self.assertIn("work", seen["path"].parts)
        self.assertFalse(seen["path"].exists())

    def test_failed_analysis_rolls_back_without_orphan_files(self):
        with patch("forensics.services.analyze_file", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                self.ingest()
        self.assertEqual((EvidenceItem.objects.count(), self.stored_files()), (0, []))

    def test_same_content_uploaded_twice_gives_two_items_with_same_hash(self):
        a, b = self.ingest(), self.ingest()
        self.assertNotEqual(a.pk, b.pk)
        self.assertEqual(a.sha256, b.sha256)
        self.assertNotEqual(a.stored_name, b.stored_name)

    def test_case_reference_is_validated(self):
        resp = self.upload_file(user=self.investigator, case_reference="bad<script>")
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.context["form"].errors.get("case_reference"))
        self.assertEqual(EvidenceItem.objects.count(), 0)


class IntegrityTests(EvidenceTestCase):
    def setUp(self):
        super().setUp()
        self.item = self.ingest()
        self.client.force_login(self.investigator)

    def verify(self):
        return self.client.post(reverse("forensics:item_verify", args=[self.item.pk]), follow=True)

    def test_unchanged_file_verifies(self):
        resp = self.verify()
        self.assertContains(resp, "matches the recorded value")
        self.item.refresh_from_db()
        self.assertEqual(self.item.integrity_status, IntegrityStatus.VERIFIED)
        self.assertTrue(self.item.custody_events.filter(action=CustodyAction.INTEGRITY_OK).exists())
        self.assertTrue(AuditEvent.objects.filter(action=AuditAction.EVIDENCE_VERIFIED).exists())

    def test_modified_file_is_detected(self):
        path = self.stored_path(self.item)
        path.chmod(0o600)
        path.write_bytes(PDF + b"tampered")
        resp = self.verify()
        self.assertContains(resp, "no longer matches")
        self.item.refresh_from_db()
        self.assertEqual(self.item.integrity_status, IntegrityStatus.FAILED)
        self.assertEqual(self.item.sha256, hashlib.sha256(PDF).hexdigest())  # the recorded hash is never overwritten
        self.assertTrue(self.item.custody_events.filter(action=CustodyAction.INTEGRITY_FAILED).exists())
        self.assertTrue(AuditEvent.objects.filter(action=AuditAction.EVIDENCE_INTEGRITY_FAILED).exists())

    def test_missing_file_is_detected(self):
        path = self.stored_path(self.item)
        path.chmod(0o600)
        path.unlink()
        resp = self.verify()
        self.assertContains(resp, "missing")
        self.item.refresh_from_db()
        self.assertEqual(self.item.integrity_status, IntegrityStatus.MISSING)

    def test_failure_then_restore_then_pass(self):
        path = self.stored_path(self.item)
        path.chmod(0o600)
        path.write_bytes(b"x")
        self.verify()
        path.write_bytes(PDF)
        self.verify()
        self.item.refresh_from_db()
        self.assertEqual(self.item.integrity_status, IntegrityStatus.VERIFIED)
        actions = [e.action for e in self.item.custody_events.all()]
        self.assertIn(CustodyAction.INTEGRITY_FAILED, actions)  # history of the failure is kept

    def test_verify_all_summary_and_limit(self):
        self.ingest("b.txt", b"second")
        resp = self.client.post(reverse("forensics:verify_all"), follow=True)
        self.assertContains(resp, "Checked 2 item(s): 2 passed, 0 failed")
        with override_settings(EVIDENCE_VERIFY_ALL_LIMIT=1):
            resp = self.client.post(reverse("forensics:verify_all"), follow=True)
            self.assertContains(resp, "1 more item(s) were not checked")

    def test_verify_all_reports_failures(self):
        path = self.stored_path(self.item)
        path.chmod(0o600)
        path.write_bytes(b"changed")
        resp = self.client.post(reverse("forensics:verify_all"), follow=True)
        self.assertContains(resp, "1 failed")

    def test_reviewer_cannot_verify(self):
        self.client.force_login(self.reviewer)
        self.assertEqual(self.client.post(reverse("forensics:item_verify", args=[self.item.pk])).status_code, 403)
        self.assertEqual(self.client.post(reverse("forensics:verify_all")).status_code, 403)

    def test_verify_requires_post(self):
        self.assertEqual(self.client.get(reverse("forensics:item_verify", args=[self.item.pk])).status_code, 405)


class DownloadTests(EvidenceTestCase):
    def setUp(self):
        super().setUp()
        self.item = self.ingest("secret report.pdf", PDF)

    def download(self, user):
        self.client.force_login(user)
        return self.client.post(reverse("forensics:item_download", args=[self.item.pk]))

    def test_download_returns_exact_bytes_as_safe_attachment(self):
        resp = self.download(self.investigator)
        self.assertEqual(b"".join(resp.streaming_content), PDF)
        self.assertIn("attachment", resp["Content-Disposition"])
        self.assertEqual(resp["Content-Type"], "application/octet-stream")
        self.assertEqual(resp["X-Content-Type-Options"], "nosniff")
        self.assertEqual(resp["Cache-Control"], "no-store")
        self.assertIn("sandbox", resp["Content-Security-Policy"])
        resp.close()

    def test_download_is_logged_in_custody_and_audit(self):
        self.download(self.investigator).close()
        self.assertTrue(self.item.custody_events.filter(action=CustodyAction.DOWNLOADED, actor_label="inv1").exists())
        self.assertTrue(AuditEvent.objects.filter(action=AuditAction.EVIDENCE_DOWNLOADED).exists())

    def test_reviewer_cannot_download(self):
        self.assertEqual(self.download(self.reviewer).status_code, 403)
        self.assertFalse(self.item.custody_events.filter(action=CustodyAction.DOWNLOADED).exists())

    def test_anonymous_cannot_download(self):
        resp = Client().post(reverse("forensics:item_download", args=[self.item.pk]))
        self.assertEqual(resp.status_code, 302)

    def test_download_is_post_only(self):
        self.client.force_login(self.investigator)
        self.assertEqual(self.client.get(reverse("forensics:item_download", args=[self.item.pk])).status_code, 405)

    def test_missing_file_gives_error_not_crash(self):
        path = self.stored_path(self.item)
        path.chmod(0o600)
        path.unlink()
        self.client.force_login(self.investigator)
        resp = self.client.post(reverse("forensics:item_download", args=[self.item.pk]), follow=True)
        self.assertContains(resp, "could not be found")

    def test_evidence_has_no_public_url(self):
        for guess in (f"/media/{self.item.stored_name}", f"/static/{self.item.stored_name}", f"/evidence_store/originals/{self.item.stored_name[:2]}/{self.item.stored_name}"):
            self.assertEqual(Client().get(guess).status_code, 404, guess)


class NotesAndDetailsTests(EvidenceTestCase):
    def setUp(self):
        super().setUp()
        self.item = self.ingest()
        self.client.force_login(self.investigator)

    def test_note_is_added_and_logged(self):
        resp = self.client.post(reverse("forensics:item_note", args=[self.item.pk]), {"body": "Found on desktop."}, follow=True)
        self.assertContains(resp, "Found on desktop.")
        self.assertTrue(self.item.custody_events.filter(action=CustodyAction.NOTE_ADDED).exists())
        self.assertEqual(EvidenceNote.objects.get().author_label, "inv1")

    def test_empty_note_is_rejected(self):
        resp = self.client.post(reverse("forensics:item_note", args=[self.item.pk]), {"body": "   "})
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(EvidenceNote.objects.count(), 0)

    def test_note_is_escaped(self):
        self.client.post(reverse("forensics:item_note", args=[self.item.pk]), {"body": "<script>alert(1)</script>"})
        resp = self.client.get(reverse("forensics:item_detail", args=[self.item.pk]))
        self.assertNotContains(resp, "<script>alert(1)</script>")
        self.assertContains(resp, "&lt;script&gt;alert(1)&lt;/script&gt;")

    def test_notes_cannot_be_changed_or_deleted(self):
        note = services.add_note(self.item, self.investigator, "x")
        note.body = "edited"
        with self.assertRaises(AuditImmutableError):
            note.save()
        with self.assertRaises(AuditImmutableError):
            note.delete()
        with self.assertRaises(AuditImmutableError):
            EvidenceNote.objects.all().update(body="y")

    def test_case_reference_change_is_logged_with_old_and_new_values(self):
        self.client.post(reverse("forensics:item_details", args=[self.item.pk]), {"description": "Doc", "case_reference": "A-1"})
        self.client.post(reverse("forensics:item_details", args=[self.item.pk]), {"description": "Doc", "case_reference": "A-2"})
        self.item.refresh_from_db()
        self.assertEqual(self.item.case_reference, "A-2")
        details = [e.detail for e in self.item.custody_events.filter(action=CustodyAction.DETAILS_UPDATED)]
        self.assertTrue(any("'A-1' -> 'A-2'" in d for d in details))

    def test_unchanged_details_create_no_log_entry(self):
        before = self.item.custody_events.count()
        self.client.post(reverse("forensics:item_details", args=[self.item.pk]), {"description": "", "case_reference": ""})
        self.assertEqual(self.item.custody_events.count(), before)

    def test_invalid_case_reference_rejected(self):
        resp = self.client.post(reverse("forensics:item_details", args=[self.item.pk]), {"description": "", "case_reference": "x;DROP"})
        self.assertEqual(resp.status_code, 400)

    def test_reviewer_cannot_annotate(self):
        self.client.force_login(self.reviewer)
        self.assertEqual(self.client.post(reverse("forensics:item_note", args=[self.item.pk]), {"body": "x"}).status_code, 403)
        self.assertEqual(self.client.post(reverse("forensics:item_details", args=[self.item.pk]), {"case_reference": "X"}).status_code, 403)
        page = self.client.get(reverse("forensics:item_detail", args=[self.item.pk]))
        self.assertEqual(page.status_code, 200)
        self.assertNotContains(page, "Download original")
        self.assertNotContains(page, "Verify integrity now")


class CustodyAndImmutabilityTests(EvidenceTestCase):
    def setUp(self):
        super().setUp()
        self.item = self.ingest()
        self.client.force_login(self.investigator)

    def tamper(self, sql, params):
        with connection.cursor() as cursor:
            cursor.execute(sql, params)

    def test_editing_a_custody_entry_behind_the_apps_back_breaks_the_chain(self):
        first = self.item.custody_events.first()
        self.tamper("UPDATE forensics_custodyevent SET detail = %s WHERE id = %s", ["Altered after the fact", first.pk])
        ok, bad, _ = services.chain_status(self.item)
        self.assertEqual((ok, bad), (False, 0))
        page = self.client.get(reverse("forensics:item_detail", args=[self.item.pk]))
        self.assertContains(page, "BROKEN")

    def test_removing_a_custody_entry_breaks_the_chain(self):
        middle = list(self.item.custody_events.all())[1]
        self.tamper("DELETE FROM forensics_custodyevent WHERE id = %s", [middle.pk])
        self.assertFalse(services.chain_status(self.item)[0])

    def test_intact_chain_after_many_actions(self):
        services.verify_item(self.item, self.investigator)
        services.add_note(self.item, self.investigator, "n")
        services.update_details(self.item, self.investigator, description="d", case_reference="C-1")
        ok, bad, count = services.chain_status(self.item)
        self.assertEqual((ok, bad, count), (True, None, 6))

    def test_custody_events_cannot_be_changed_via_the_orm(self):
        event = self.item.custody_events.first()
        event.detail = "x"
        with self.assertRaises(AuditImmutableError):
            event.save()
        with self.assertRaises(AuditImmutableError):
            event.delete()
        with self.assertRaises(AuditImmutableError):
            CustodyEvent.objects.all().update(detail="x")
        with self.assertRaises(AuditImmutableError):
            CustodyEvent.objects.all().delete()

    def test_recorded_facts_cannot_be_changed_or_deleted(self):
        self.item.sha256 = "0" * 64
        with self.assertRaises(EvidenceImmutableError):
            self.item.save()
        with self.assertRaises(EvidenceImmutableError):
            self.item.save(update_fields=["sha256"])
        with self.assertRaises(EvidenceImmutableError):
            self.item.delete()
        with self.assertRaises(EvidenceImmutableError):
            EvidenceItem.objects.all().delete()
        self.item.refresh_from_db()
        self.assertEqual(self.item.sha256, hashlib.sha256(PDF).hexdigest())

    def test_evidence_id_helpers(self):
        self.assertEqual(EvidenceItem.pk_from_evidence_id(self.item.evidence_id), self.item.pk)
        self.assertIsNone(EvidenceItem.pk_from_evidence_id("not-an-id"))
        self.assertIsNone(EvidenceItem.pk_from_evidence_id("EV-2026-1; DROP"))


class VaultAndExportTests(EvidenceTestCase):
    def setUp(self):
        super().setUp()
        self.a = self.ingest("alpha.pdf", PDF, case_reference="CASE-1")
        self.b = self.ingest("=HYPERLINK(1).txt", b"beta text", case_reference="CASE-2")
        self.c = self.ingest("holiday.jpg", pe_bytes())
        self.client.force_login(self.reviewer)

    def names(self, **params):
        resp = self.client.get(reverse("forensics:vault"), params)
        return {i.original_filename for i in resp.context["items"]}

    def test_reviewer_can_browse_the_vault(self):
        self.assertEqual(len(self.names()), 3)

    def test_anonymous_is_redirected(self):
        for name in ("vault", "export_inventory_csv", "export_integrity_json"):
            self.assertEqual(Client().get(reverse(f"forensics:{name}")).status_code, 302)
        self.assertEqual(Client().get(reverse("forensics:item_detail", args=[self.a.pk])).status_code, 302)

    def test_search_by_evidence_id_name_hash_and_case(self):
        self.assertEqual(self.names(q=self.a.evidence_id), {"alpha.pdf"})
        self.assertEqual(self.names(q="alpha"), {"alpha.pdf"})
        self.assertEqual(self.names(q=self.a.sha256[:12]), {"alpha.pdf"})
        self.assertEqual(self.names(q="CASE-2"), {"=HYPERLINK(1).txt"})

    def test_filters(self):
        self.assertEqual(self.names(mismatch="1"), {"holiday.jpg"})
        self.assertEqual(self.names(risk="high"), {"holiday.jpg"})
        self.assertEqual(len(self.names(status="verified")), 3)
        self.assertEqual(self.names(status="failed"), set())
        self.assertEqual(self.client.get(reverse("forensics:vault"), {"status": "'; DROP TABLE x"}).status_code, 200)

    def test_inventory_csv_is_complete_and_formula_safe(self):
        resp = self.client.get(reverse("forensics:export_inventory_csv"))
        self.assertIn("attachment", resp["Content-Disposition"])
        rows = list(csv.DictReader(io.StringIO(resp.content.decode())))
        self.assertEqual(len(rows), 3)
        by_name = {r["original_filename"]: r for r in rows}
        self.assertEqual(by_name["alpha.pdf"]["sha256"], self.a.sha256)
        self.assertIn("'=HYPERLINK(1).txt", by_name)  # a leading = is neutralised
        self.assertEqual(by_name["holiday.jpg"]["extension_mismatch"], "True")

    def test_exports_respect_filters(self):
        rows = list(csv.DictReader(io.StringIO(self.client.get(reverse("forensics:export_inventory_csv"), {"q": "alpha"}).content.decode())))
        self.assertEqual([r["original_filename"] for r in rows], ["alpha.pdf"])

    def test_inventory_json(self):
        data = json.loads(self.client.get(reverse("forensics:export_inventory_json")).content)
        self.assertEqual(len(data["items"]), 3)
        self.assertIn("timestamps", data["note"].lower())

    def test_integrity_report_json_and_html(self):
        data = json.loads(self.client.get(reverse("forensics:export_integrity_json")).content)
        self.assertEqual((data["total"], data["summary"]["Verified"]), (3, 3))
        self.assertTrue(all(i["custody_chain_intact"] for i in data["items"]))
        html = self.client.get(reverse("forensics:export_integrity_html"))
        self.assertContains(html, self.a.sha256)
        self.assertIn("attachment", html["Content-Disposition"])
        printable = self.client.get(reverse("forensics:export_integrity_html"), {"print": "1"})
        self.assertContains(printable, "data-print")
        self.assertNotIn("Content-Disposition", printable)

    def test_integrity_report_shows_failures(self):
        path = self.stored_path(self.a)
        path.chmod(0o600)
        path.write_bytes(b"x")
        services.verify_item(self.a, self.investigator)
        data = json.loads(self.client.get(reverse("forensics:export_integrity_json")).content)
        self.assertEqual(data["summary"]["Failed"], 1)

    def test_item_reports_include_custody_log(self):
        data = json.loads(self.client.get(reverse("forensics:item_report_json", args=[self.a.pk])).content)
        self.assertEqual(data["item"]["sha256"], self.a.sha256)
        self.assertTrue(data["custody_chain"]["intact"])
        self.assertEqual(len(data["custody_log"]), 3)
        html = self.client.get(reverse("forensics:item_report_html", args=[self.a.pk]))
        self.assertContains(html, "Chain of custody")
        self.assertContains(html, "do not prove when the")

    def test_html_report_escapes_filenames(self):
        evil = self.ingest("<img src=x onerror=alert(1)>.txt", b"x")
        html = self.client.get(reverse("forensics:item_report_html", args=[evil.pk]))
        self.assertNotContains(html, "<img src=x")
        self.assertContains(html, "&lt;img src=x")
        page = self.client.get(reverse("forensics:item_detail", args=[evil.pk]))
        self.assertNotContains(page, "<img src=x")

    def test_exports_are_audited(self):
        self.client.get(reverse("forensics:export_inventory_csv"))
        self.client.get(reverse("forensics:item_report_json", args=[self.a.pk]))
        self.assertEqual(AuditEvent.objects.filter(action=AuditAction.EVIDENCE_EXPORTED).count(), 2)


class DashboardAndNavTests(EvidenceTestCase):
    def test_dashboard_shows_real_evidence_numbers(self):
        a, b = self.ingest("a.pdf", PDF), self.ingest("b.jpg", pe_bytes())
        path = self.stored_path(a)
        path.chmod(0o600)
        path.write_bytes(b"x")
        services.verify_item(a, self.investigator)
        self.client.force_login(self.investigator)
        ctx = self.client.get(reverse("core:dashboard")).context
        self.assertEqual((ctx["evidence_total"], ctx["evidence_verified"], ctx["evidence_failed"], ctx["evidence_mismatches"]), (2, 1, 1, 1))

    def test_empty_state_when_no_evidence(self):
        self.client.force_login(self.investigator)
        self.assertContains(self.client.get(reverse("core:dashboard")), "No evidence yet")

    def test_upload_page_loads_for_every_role(self):
        for user in (self.admin, self.investigator, self.reviewer):
            self.client.force_login(user)
            self.assertEqual(self.client.get(reverse("forensics:upload")).status_code, 200)
