
"""Unit tests for the forensic core: storage, hashing, file types, metadata, hash chain.

Pure Python: no Django and no network. Sample files are generated on the fly.
"""

import gzip
import hashlib
import io
import os
import sqlite3
import stat
import struct
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from forensics.filetype import detect_bytes, detect_file
from forensics.hashchain import GENESIS, entry_hash, verify_chain
from forensics.metadata import analyze_file, check_extension, file_extension, sanitize_filename
from forensics.storage import EvidenceStore, StoredFileMissing, UploadTooLarge

PNG = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", 640, 480) + b"\x08\x06\x00\x00\x00" + b"\x00" * 20


def pe_bytes():
    data = bytearray(256)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = (0x80).to_bytes(4, "little")
    data[0x80:0x84] = b"PE\x00\x00"
    return bytes(data)


def zip_bytes(names: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, content in names.items():
            z.writestr(name, content)
    return buf.getvalue()


class TempCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def write(self, name, data: bytes) -> Path:
        path = self.dir / name
        path.write_bytes(data)
        return path


class StorageTests(TempCase):
    def setUp(self):
        super().setUp()
        self.store = EvidenceStore(self.dir / "vault")

    def test_save_hashes_while_writing_and_matches_independent_hash(self):
        data = os.urandom(300_000)
        stored = self.store.save([data[:100_000], data[100_000:]], max_bytes=10**7)
        self.assertEqual(stored.sha256, hashlib.sha256(data).hexdigest())
        self.assertEqual(stored.md5, hashlib.md5(data).hexdigest())
        self.assertEqual((stored.size, len(stored.stored_name)), (len(data), 32))
        self.assertEqual(self.store.hash_original(stored.stored_name), (stored.sha256, stored.md5, len(data)))

    def test_original_is_read_only_and_uses_server_side_name(self):
        stored = self.store.save([b"evidence"], 1000)
        path = self.store.path_for(stored.stored_name)
        mode = stat.S_IMODE(path.stat().st_mode)
        self.assertEqual(mode & 0o222, 0)
        self.assertNotIn("evidence", str(path))
        self.assertTrue(str(path).startswith(str(self.dir / "vault")))

    def test_upload_over_limit_is_rejected_and_leaves_nothing_behind(self):
        with self.assertRaises(UploadTooLarge):
            self.store.save([b"a" * 600, b"b" * 600], max_bytes=1000)
        self.assertEqual(list((self.dir / "vault" / "incoming").iterdir()), [])
        self.assertEqual([p for p in (self.dir / "vault" / "originals").rglob("*") if p.is_file()], [])

    def test_path_traversal_names_are_refused(self):
        for bad in ("../../etc/passwd", "a" * 31, "A" * 32, "x" * 32, "", "0" * 32 + "/..", None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.store.path_for(bad)

    def test_missing_file(self):
        with self.assertRaises(StoredFileMissing):
            self.store.hash_original("0" * 32)
        self.assertFalse(self.store.exists("0" * 32))

    def test_symlinked_original_is_not_followed(self):
        stored = self.store.save([b"real"], 1000)
        path = self.store.path_for(stored.stored_name)
        outside = self.write("outside.txt", b"secret")
        path.chmod(0o600)
        path.unlink()

        try:
            path.symlink_to(outside)
        except OSError:
            self.skipTest("Symbolic links are not permitted on this system.")

        with self.assertRaises(StoredFileMissing):
            self.store.hash_original(stored.stored_name)

    def test_working_copy_is_identical_separate_and_deleted(self):
        data = b"original bytes"
        stored = self.store.save([data], 1000)
        original = self.store.path_for(stored.stored_name)
        with self.store.working_copy(stored.stored_name) as copy:
            self.assertNotEqual(copy, original)
            self.assertEqual(copy.read_bytes(), data)
            copy.write_bytes(b"tampered working copy")
            seen = copy
        self.assertFalse(seen.exists())
        self.assertEqual(original.read_bytes(), data)
        self.assertEqual(self.store.hash_original(stored.stored_name)[0], stored.sha256)

    def test_tampering_with_the_original_is_detected_by_rehash(self):
        stored = self.store.save([b"evidence"], 1000)
        path = self.store.path_for(stored.stored_name)
        path.chmod(0o600)
        path.write_bytes(b"evidencX")
        self.assertNotEqual(self.store.hash_original(stored.stored_name)[0], stored.sha256)

    def test_two_saves_get_different_names(self):
        a, b = self.store.save([b"x"], 10), self.store.save([b"x"], 10)
        self.assertNotEqual(a.stored_name, b.stored_name)
        self.assertEqual(a.sha256, b.sha256)

    def test_directories_are_private(self):
        if sys.platform == "win32":
            self.skipTest("Unix permission bits are not enforced the same way on Windows.")

        mode = stat.S_IMODE((self.dir / "vault").stat().st_mode)
        self.assertEqual(mode & 0o077, 0)


class FileTypeTests(TempCase):
    def detect(self, name, data):
        return detect_file(self.write(name, data))

    def test_common_formats(self):
        cases = {
            "image/png": PNG,
            "image/jpeg": b"\xff\xd8\xff\xe0" + b"\x00" * 50,
            "image/gif": b"GIF89a" + b"\x00" * 20,
            "application/pdf": b"%PDF-1.7\n%...",
            "application/x-elf": b"\x7fELF" + b"\x00" * 60,
            "application/vnd.microsoft.portable-executable": pe_bytes(),
            "application/vnd.sqlite3": b"SQLite format 3\x00" + b"\x00" * 100,
            "application/gzip": gzip.compress(b"hello"),
            "application/vnd.tcpdump.pcap": b"\xd4\xc3\xb2\xa1" + b"\x00" * 30,
            "application/x-pcapng": b"\x0a\x0d\x0d\x0a" + b"\x00" * 30,
            "application/x-ewf": b"EVF\x09\x0d\x0a\xff\x00" + b"\x00" * 30,
            "application/x-dmp": b"MDMP" + b"\x00" * 30,
        }
        for mime, data in cases.items():
            with self.subTest(mime=mime):
                self.assertEqual(self.detect("sample.bin", data).mime, mime)

    def test_real_sqlite_and_tar_and_riff(self):
        db = self.dir / "x.db"
        con = sqlite3.connect(db)
        con.execute("create table t(a)")
        con.commit()
        con.close()
        self.assertEqual(detect_file(db).mime, "application/vnd.sqlite3")
        tar = self.dir / "x.tar"
        with tarfile.open(tar, "w") as t:
            info = tarfile.TarInfo("a.txt")
            info.size = 3
            t.addfile(info, io.BytesIO(b"abc"))
        self.assertEqual(detect_file(tar).mime, "application/x-tar")
        self.assertEqual(self.detect("a.wav", b"RIFF\x00\x00\x00\x00WAVEfmt ").mime, "audio/wav")
        self.assertEqual(self.detect("a.webp", b"RIFF\x00\x00\x00\x00WEBPVP8 ").mime, "image/webp")

    def test_zip_containers_are_distinguished_by_entry_names(self):
        docx = zip_bytes({"[Content_Types].xml": "<x/>", "word/document.xml": "<x/>"})
        xlsx = zip_bytes({"[Content_Types].xml": "<x/>", "xl/workbook.xml": "<x/>"})
        jar = zip_bytes({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0"})
        apk = zip_bytes({"AndroidManifest.xml": "x", "classes.dex": "x"})
        odt = zip_bytes({"mimetype": "application/vnd.oasis.opendocument.text", "content.xml": "<x/>"})
        plain = zip_bytes({"a.txt": "hello"})
        self.assertIn("wordprocessingml", self.detect("a.zip", docx).mime)
        self.assertIn("spreadsheetml", self.detect("a.zip", xlsx).mime)
        self.assertEqual(self.detect("a.zip", jar).mime, "application/java-archive")
        self.assertEqual(self.detect("a.zip", apk).mime, "application/vnd.android.package-archive")
        self.assertEqual(self.detect("a.zip", odt).mime, "application/vnd.oasis.opendocument.text")
        plain_detection = self.detect("a.zip", plain)
        self.assertEqual((plain_detection.mime, plain_detection.details["entries"]), ("application/zip", 1))

    def test_damaged_zip_is_reported_not_crashed(self):
        det = self.detect("bad.zip", b"PK\x03\x04" + b"\x00" * 40)
        self.assertEqual(det.mime, "application/zip")
        self.assertTrue(det.details.get("damaged"))

    def test_text_variants(self):
        self.assertEqual(self.detect("a", b"hello world\nline two\n").mime, "text/plain")
        self.assertEqual(self.detect("a", b"<!DOCTYPE html><html></html>").mime, "text/html")
        self.assertEqual(self.detect("a", b"<?xml version='1.0'?><root/>").mime, "application/xml")
        svg = self.detect("a", b"<svg xmlns='http://www.w3.org/2000/svg'></svg>")
        self.assertEqual((svg.mime, svg.kind), ("image/svg+xml", "image"))
        script = self.detect("a", b"#!/bin/sh\necho hi\n")
        self.assertTrue(script.is_executable)
        self.assertTrue(self.detect("a", b"<?php echo 1; ?>").is_executable)
        self.assertEqual(self.detect("a", "héllo wörld".encode()).mime, "text/plain")

    def test_unknown_binary_and_empty(self):
        self.assertEqual(self.detect("a", os.urandom(512) + b"\x00").mime, "application/octet-stream")
        self.assertEqual(self.detect("a", b"").mime, "application/octet-stream")

    def test_text_starting_with_mz_is_not_an_executable(self):
        self.assertEqual(self.detect("a", b"MZ is a nice abbreviation in plain text.").mime, "text/plain")

    def test_detect_bytes_never_reads_beyond_buffer(self):
        for n in range(0, 12):
            detect_bytes(b"\x89PNG\r\n\x1a\n"[:n])


class ExtensionMismatchTests(TempCase):
    def analysis(self, name, data):
        return analyze_file(self.write("sample.bin", data), name)

    def test_matching_extension_is_clean(self):
        a = self.analysis("photo.png", PNG)
        self.assertFalse(a.mismatch.is_mismatch)
        self.assertEqual((a.risk_level, a.extra["dimensions"]), ("none", "640 x 480"))

    def test_executable_disguised_as_image_is_high_risk(self):
        a = self.analysis("holiday.jpg", pe_bytes())
        self.assertTrue(a.mismatch.is_mismatch)
        self.assertEqual((a.mismatch.severity, a.risk_level), ("high", "high"))
        self.assertIn("Windows executable", a.mismatch.message)

    def test_same_kind_mismatch_is_low(self):
        a = self.analysis("photo.png", b"\xff\xd8\xff\xe0" + b"\x00" * 50)
        self.assertEqual(a.mismatch.severity, "low")

    def test_different_kind_mismatch_is_medium(self):
        a = self.analysis("report.pdf", PNG)
        self.assertEqual(a.mismatch.severity, "medium")

    def test_unknown_extension_with_executable_content_is_flagged(self):
        a = self.analysis("data.dat", b"\x7fELF" + b"\x00" * 60)
        self.assertEqual(a.mismatch.severity, "high")

    def test_unknown_extension_with_normal_content_is_fine(self):
        self.assertFalse(self.analysis("data.xyz", b"just text").mismatch.is_mismatch)

    def test_no_extension_is_not_a_mismatch(self):
        self.assertFalse(self.analysis("README", b"just text").mismatch.is_mismatch)

    def test_docx_that_is_a_plain_zip_is_flagged(self):
        a = self.analysis("letter.docx", zip_bytes({"a.txt": "x"}))
        self.assertTrue(a.mismatch.is_mismatch)
        a = self.analysis("letter.docx", zip_bytes({"[Content_Types].xml": "<x/>", "word/document.xml": "<x/>"}))
        self.assertFalse(a.mismatch.is_mismatch)

    def test_text_extensions_accept_text_but_not_binary(self):
        self.assertFalse(self.analysis("notes.txt", b"hello").mismatch.is_mismatch)
        self.assertTrue(self.analysis("notes.txt", pe_bytes()).mismatch.is_mismatch)
        self.assertFalse(self.analysis("page.html", b"<html></html>").mismatch.is_mismatch)

    def test_check_extension_function_directly(self):
        det = detect_bytes(pe_bytes())
        self.assertEqual(check_extension("exe", det).is_mismatch, False)
        self.assertEqual(check_extension("png", det).severity, "high")
        self.assertEqual(check_extension("", det).is_mismatch, False)


class FlagTests(TempCase):
    def analysis(self, name, data, claimed=""):
        return analyze_file(self.write("sample.bin", data), name, claimed)

    def test_double_extension(self):
        a = self.analysis("invoice.pdf.exe", pe_bytes())
        self.assertTrue(any("Double extension" in f for f in a.flags))
        self.assertEqual(a.risk_level, "high")

    def test_bidi_override_in_filename(self):
        a = self.analysis("photo\u202egpj.exe", pe_bytes())
        self.assertTrue(any("direction-control" in f for f in a.flags))

    def test_escaped_bidi_override_in_sanitized_name_is_still_flagged(self):
        shown = sanitize_filename("photo\u202egpj.exe")
        a = self.analysis(shown, pe_bytes())
        self.assertTrue(any("direction-control" in f for f in a.flags))

    def test_empty_file(self):
        a = self.analysis("empty.txt", b"")
        self.assertTrue(any("empty" in f for f in a.flags))
        self.assertIsNone(a.entropy)

    def test_high_entropy_flagged_for_unknown_data_but_not_for_images(self):
        noise = os.urandom(65536)
        self.assertTrue(any("entropy" in f for f in self.analysis("blob.dat", noise).flags))
        self.assertFalse(any("entropy" in f for f in self.analysis("photo.jpg", b"\xff\xd8\xff\xe0" + noise).flags))

    def test_pdf_active_content_keywords(self):
        a = self.analysis("doc.pdf", b"%PDF-1.4\n1 0 obj << /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>")
        self.assertEqual(a.risk_level, "medium")
        self.assertIn("/JavaScript", a.extra["pdf_keywords"])
        self.assertEqual(a.extra["pdf_version"], "1.4")
        self.assertEqual(self.analysis("clean.pdf", b"%PDF-1.7\nhello").flags, [])

    def test_zip_path_traversal_names_flagged(self):
        a = self.analysis("a.zip", zip_bytes({"../../evil.sh": "x"}))
        self.assertTrue(any("path-traversal" in f for f in a.flags))

    def test_macro_project_flagged(self):
        data = zip_bytes({"[Content_Types].xml": "<x/>", "word/document.xml": "<x/>", "word/vbaProject.bin": "x"})
        self.assertTrue(any("VBA" in f for f in self.analysis("m.docx", data).flags))

    def test_svg_with_script(self):
        a = self.analysis("a.svg", b"<svg xmlns='x'><script>alert(1)</script></svg>")
        self.assertTrue(any("SVG contains script" in f for f in a.flags))

    def test_browser_type_disagreement_is_low_flag(self):
        a = self.analysis("photo.png", PNG, claimed="application/pdf")
        self.assertTrue(any("Browser-reported" in f for f in a.flags))
        self.assertFalse(any("Browser-reported" in f for f in self.analysis("photo.png", PNG, claimed="image/png").flags))
        self.assertFalse(any("Browser-reported" in f for f in self.analysis("a.txt", b"hi", claimed="application/octet-stream").flags))

    def test_flags_never_execute_or_modify_the_file(self):
        path = self.write("sample.bin", pe_bytes())
        before = hashlib.sha256(path.read_bytes()).hexdigest()
        analyze_file(path, "x.exe")
        self.assertEqual(before, hashlib.sha256(path.read_bytes()).hexdigest())


class FilenameTests(unittest.TestCase):
    def test_sanitize(self):
        self.assertEqual(sanitize_filename("../../etc/passwd"), "passwd")
        self.assertEqual(sanitize_filename("C:\\Users\\bob\\report.pdf"), "report.pdf")
        self.assertEqual(sanitize_filename("a\x00b\x07c.txt"), "a\\u0000b\\u0007c.txt")
        self.assertEqual(sanitize_filename("photo\u202egpj.exe"), "photo\\u202egpj.exe")
        self.assertEqual(sanitize_filename(""), "unnamed")
        self.assertEqual(sanitize_filename("..."), "unnamed")
        self.assertEqual(sanitize_filename(None), "unnamed")
        self.assertLessEqual(len(sanitize_filename("x" * 400 + ".pdf")), 255)
        self.assertTrue(sanitize_filename("x" * 400 + ".pdf").endswith(".pdf"))

    def test_extension(self):
        self.assertEqual(file_extension("Archive.TAR.GZ"), "gz")
        self.assertEqual(file_extension("noext"), "")
        self.assertEqual(file_extension(".bashrc"), "")
        self.assertEqual(file_extension("a.b.c"), "c")


class HashChainTests(unittest.TestCase):
    def build(self, n=4):
        entries, prev = [], GENESIS
        for i in range(n):
            fields = {"action": f"a{i}", "detail": f"d{i}", "actor": "bob", "ts": f"2026-01-0{i + 1}"}
            h = entry_hash(prev, fields)
            entries.append({"fields": fields, "prev_hash": prev, "entry_hash": h})
            prev = h
        return entries

    def test_intact_chain(self):
        self.assertEqual(verify_chain(self.build()), (True, None))
        self.assertEqual(verify_chain([]), (True, None))

    def test_modified_entry_is_detected(self):
        entries = self.build()
        entries[2]["fields"]["detail"] = "changed"
        self.assertEqual(verify_chain(entries), (False, 2))

    def test_removed_entry_is_detected(self):
        entries = self.build()
        del entries[1]
        self.assertEqual(verify_chain(entries), (False, 1))

    def test_reordered_entries_are_detected(self):
        entries = self.build()
        entries[1], entries[2] = entries[2], entries[1]
        self.assertFalse(verify_chain(entries)[0])

    def test_removing_the_first_entry_is_detected(self):
        entries = self.build()
        self.assertEqual(verify_chain(entries[1:]), (False, 0))

    def test_hash_is_deterministic_and_field_sensitive(self):
        f = {"a": "1", "b": "2"}
        self.assertEqual(entry_hash(GENESIS, f), entry_hash(GENESIS, {"b": "2", "a": "1"}))
        self.assertNotEqual(entry_hash(GENESIS, f), entry_hash(GENESIS, {"a": "1", "b": "3"}))


if __name__ == "__main__":
    unittest.main()
