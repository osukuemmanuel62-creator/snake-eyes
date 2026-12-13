"""File-type detection from content ("magic bytes"), not from the file name.

Standard library only. Files are never executed, imported or extracted: only the first
few KiB are read, and for ZIP containers only the list of entry *names* is read.
"""

from __future__ import annotations

import codecs
import zipfile
from dataclasses import dataclass, field

HEADER_BYTES = 36 * 1024  # enough for ISO 9660 (offset 0x8001) and tar (offset 257)
MAX_ZIP_ENTRIES = 10000

OOXML = {
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
}
ZIP_DERIVED = {
    *OOXML.values(),
    "application/zip",
    "application/java-archive",
    "application/vnd.android.package-archive",
    "application/vnd.oasis.opendocument.text",
    "application/vnd.oasis.opendocument.spreadsheet",
    "application/vnd.oasis.opendocument.presentation",
    "application/epub+zip",
    "application/vnd.openxmlformats-officedocument",
}
TEXTLIKE = {"text/plain", "text/html", "application/xml", "image/svg+xml", "text/x-script", "text/x-php"}
PE = "application/vnd.microsoft.portable-executable"
ELF = "application/x-elf"
PCAP = "application/vnd.tcpdump.pcap"
SQLITE = "application/vnd.sqlite3"
OLE = "application/x-ole-storage"
UNKNOWN = "application/octet-stream"


@dataclass(frozen=True)
class Detection:
    mime: str
    label: str
    kind: str  # image document archive executable audio video database text capture disk memory other
    details: dict = field(default_factory=dict, compare=False)

    @property
    def is_executable(self) -> bool:
        return self.kind == "executable"


# (offset, magic bytes, mime, label, kind)
_SIGNATURES: list[tuple[int, bytes, str, str, str]] = [
    (0, b"\x89PNG\r\n\x1a\n", "image/png", "PNG image", "image"),
    (0, b"\xff\xd8\xff", "image/jpeg", "JPEG image", "image"),
    (0, b"GIF87a", "image/gif", "GIF image", "image"),
    (0, b"GIF89a", "image/gif", "GIF image", "image"),
    (0, b"II*\x00", "image/tiff", "TIFF image", "image"),
    (0, b"MM\x00*", "image/tiff", "TIFF image", "image"),
    (0, b"\x00\x00\x01\x00", "image/vnd.microsoft.icon", "Windows icon", "image"),
    (0, b"%PDF-", "application/pdf", "PDF document", "document"),
    (0, b"{\\rtf", "application/rtf", "Rich Text document", "document"),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", OLE, "OLE2 container (legacy Office document or MSI)", "document"),
    (0, b"PK\x03\x04", "application/zip", "ZIP archive", "archive"),
    (0, b"PK\x05\x06", "application/zip", "ZIP archive (empty)", "archive"),
    (0, b"Rar!\x1a\x07", "application/vnd.rar", "RAR archive", "archive"),
    (0, b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed", "7-Zip archive", "archive"),
    (0, b"\x1f\x8b", "application/gzip", "Gzip compressed data", "archive"),
    (0, b"\xfd7zXZ\x00", "application/x-xz", "XZ compressed data", "archive"),
    (0, b"MSCF", "application/vnd.ms-cab-compressed", "Microsoft Cabinet archive", "archive"),
    (0, b"!<arch>\n", "application/x-archive", "Unix ar archive (e.g. .deb)", "archive"),
    (257, b"ustar", "application/x-tar", "TAR archive", "archive"),
    (0, b"\x7fELF", ELF, "ELF executable or library", "executable"),
    (0, b"\xcf\xfa\xed\xfe", "application/x-mach-binary", "Mach-O executable", "executable"),
    (0, b"\xce\xfa\xed\xfe", "application/x-mach-binary", "Mach-O executable", "executable"),
    (0, b"\xfe\xed\xfa\xcf", "application/x-mach-binary", "Mach-O executable", "executable"),
    (0, b"\xfe\xed\xfa\xce", "application/x-mach-binary", "Mach-O executable", "executable"),
    (0, b"\xca\xfe\xba\xbe", "application/java-vm", "Java class file or Mach-O universal binary", "executable"),
    (0, b"L\x00\x00\x00\x01\x14\x02\x00", "application/x-ms-shortcut", "Windows shortcut (LNK)", "executable"),
    (0, b"SQLite format 3\x00", SQLITE, "SQLite database", "database"),
    (0, b"regf", "application/x-windows-registry", "Windows registry hive", "database"),
    (0, b"ElfFile\x00", "application/x-windows-evtx", "Windows event log (EVTX)", "database"),
    (0, b"ID3", "audio/mpeg", "MP3 audio", "audio"),
    (0, b"fLaC", "audio/flac", "FLAC audio", "audio"),
    (0, b"OggS", "audio/ogg", "Ogg container", "audio"),
    (4, b"ftyp", "video/mp4", "MP4 / ISO media file", "video"),
    (0, b"\x1a\x45\xdf\xa3", "video/x-matroska", "Matroska / WebM video", "video"),
    (0, b"\xd4\xc3\xb2\xa1", PCAP, "PCAP packet capture", "capture"),
    (0, b"\xa1\xb2\xc3\xd4", PCAP, "PCAP packet capture", "capture"),
    (0, b"\x4d\x3c\xb2\xa1", PCAP, "PCAP packet capture (nanosecond)", "capture"),
    (0, b"\xa1\xb2\x3c\x4d", PCAP, "PCAP packet capture (nanosecond)", "capture"),
    (0, b"\x0a\x0d\x0d\x0a", "application/x-pcapng", "PCAPNG packet capture", "capture"),
    (0, b"EVF\x09\x0d\x0a\xff\x00", "application/x-ewf", "EnCase / EWF forensic disk image", "disk"),
    (0, b"KDMV", "application/x-vmdk", "VMware disk image", "disk"),
    (0, b"QFI\xfb", "application/x-qcow2", "QCOW2 disk image", "disk"),
    (0x8001, b"CD001", "application/x-iso9660-image", "ISO 9660 disc image", "disk"),
    (0, b"MDMP", "application/x-dmp", "Windows minidump (memory)", "memory"),
    (0, b"\xed\xab\xee\xdb", "application/x-rpm", "RPM package", "archive"),
]


def _is_text(data: bytes) -> bool:
    if not data:
        return False
    if b"\x00" in data:
        return False
    try:
        codecs.getincrementaldecoder("utf-8")().decode(data, final=False)
    except UnicodeDecodeError:
        return False
    controls = sum(1 for b in data if b < 32 and b not in (9, 10, 12, 13))
    return controls / len(data) < 0.02


def _refine_zip(path) -> Detection:
    base = Detection("application/zip", "ZIP archive", "archive")
    try:
        with zipfile.ZipFile(path) as archive:  # reads the directory only; nothing is extracted
            names = archive.namelist()[:MAX_ZIP_ENTRIES]
            details = {"entries": len(names)}
            nameset = set(names)
            if "[Content_Types].xml" in nameset:
                for ext, mime in OOXML.items():
                    prefix = {"docx": "word/", "xlsx": "xl/", "pptx": "ppt/"}[ext]
                    if any(n.startswith(prefix) for n in names):
                        return Detection(mime, f"Office Open XML ({ext})", "document", details)
                return Detection("application/vnd.openxmlformats-officedocument", "Office Open XML document", "document", details)
            if "AndroidManifest.xml" in nameset and "classes.dex" in nameset:
                return Detection("application/vnd.android.package-archive", "Android package (APK)", "executable", details)
            if "META-INF/MANIFEST.MF" in nameset:
                return Detection("application/java-archive", "Java archive (JAR)", "executable", details)
            if "mimetype" in nameset:
                try:
                    declared = archive.read("mimetype")[:100].decode("ascii", "ignore").strip()
                except Exception:  # noqa: BLE001
                    declared = ""
                if declared.startswith("application/vnd.oasis.opendocument") or declared == "application/epub+zip":
                    return Detection(declared, f"Document container ({declared.rsplit('.', 1)[-1]})", "document", details)
            return Detection("application/zip", "ZIP archive", "archive", details)
    except (zipfile.BadZipFile, OSError, NotImplementedError, RuntimeError, ValueError):
        return Detection("application/zip", "ZIP archive (damaged or truncated)", "archive", {"damaged": True})


def detect_bytes(data: bytes, path=None) -> Detection:
    """Detect from a header buffer. ``path`` is used only to look inside ZIP containers."""
    for offset, magic, mime, label, kind in _SIGNATURES:
        if data[offset : offset + len(magic)] == magic:
            if mime == "application/zip" and path is not None and label == "ZIP archive":
                return _refine_zip(path)
            return Detection(mime, label, kind)

    if data[:2] == b"MZ" and len(data) >= 64 and b"\x00" in data[2:64]:
        e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
        if 0 < e_lfanew < len(data) - 4 and data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
            return Detection(PE, "Windows executable (PE)", "executable")
        return Detection(PE, "DOS/Windows executable (MZ)", "executable")
    if data[:2] == b"BM" and len(data) >= 14 and data[6:10] == b"\x00\x00\x00\x00":
        return Detection("image/bmp", "BMP image", "image")
    if data[:3] == b"BZh" and len(data) > 3 and data[3:4] in b"123456789":
        return Detection("application/x-bzip2", "Bzip2 compressed data", "archive")
    if data[:4] == b"RIFF" and len(data) >= 12:
        form = data[8:12]
        if form == b"WEBP":
            return Detection("image/webp", "WebP image", "image")
        if form == b"WAVE":
            return Detection("audio/wav", "WAV audio", "audio")
        if form == b"AVI ":
            return Detection("video/x-msvideo", "AVI video", "video")

    head = data[:4096]
    stripped = head.lstrip(b"\xef\xbb\xbf \t\r\n")
    lowered = stripped[:1024].lower()
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return Detection("text/plain", "UTF-16 text", "text")
    if _is_text(head):
        if lowered.startswith(b"#!"):
            return Detection("text/x-script", "Script (starts with #!)", "executable")
        if lowered.startswith(b"<?php") or b"<?php" in lowered[:200]:
            return Detection("text/x-php", "PHP script", "executable")
        if lowered.startswith(b"<?xml"):
            if b"<svg" in lowered:
                return Detection("image/svg+xml", "SVG image (XML, can contain script)", "image")
            return Detection("application/xml", "XML document", "text")
        if lowered.startswith(b"<svg"):
            return Detection("image/svg+xml", "SVG image (XML, can contain script)", "image")
        if lowered.startswith((b"<!doctype html", b"<html", b"<head", b"<body", b"<script")):
            return Detection("text/html", "HTML document", "text")
        return Detection("text/plain", "Plain text", "text")
    return Detection(UNKNOWN, "Unrecognised binary data", "other")


def detect_file(path) -> Detection:
    with open(path, "rb") as handle:
        header = handle.read(HEADER_BYTES)
    return detect_bytes(header, path)
