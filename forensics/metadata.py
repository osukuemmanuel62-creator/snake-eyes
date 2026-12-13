"""Metadata extraction and basic file triage (standard library only).

Everything here inspects bytes; nothing is executed. Flags are *indicators for a human
to review*, not verdicts: a flag never proves a file is malicious.
"""

from __future__ import annotations

import math
import os
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass, field

from .filetype import TEXTLIKE, ZIP_DERIVED, Detection, detect_file

ENTROPY_BYTES = 8 * 1024 * 1024
MAX_SCAN_BYTES = 1024 * 1024

# extension -> (kind, set of acceptable detected MIME types)
_EXT_RULES: dict[str, tuple[str, set[str]]] = {}


def _add(exts: str, kind: str, mimes: set[str]) -> None:
    for ext in exts.split():
        _EXT_RULES[ext] = (kind, mimes)


_add("png", "image", {"image/png"})
_add("jpg jpeg jpe", "image", {"image/jpeg"})
_add("gif", "image", {"image/gif"})
_add("bmp", "image", {"image/bmp"})
_add("tif tiff", "image", {"image/tiff"})
_add("webp", "image", {"image/webp"})
_add("ico", "image", {"image/vnd.microsoft.icon"})
_add("svg", "image", {"image/svg+xml"})
_add("pdf", "document", {"application/pdf"})
_add("rtf", "document", {"application/rtf"})
_add("doc xls ppt msi", "document", {"application/x-ole-storage"})
_add("docx", "document", {"application/vnd.openxmlformats-officedocument.wordprocessingml.document"})
_add("xlsx", "document", {"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"})
_add("pptx", "document", {"application/vnd.openxmlformats-officedocument.presentationml.presentation"})
_add("odt", "document", {"application/vnd.oasis.opendocument.text"})
_add("ods", "document", {"application/vnd.oasis.opendocument.spreadsheet"})
_add("odp", "document", {"application/vnd.oasis.opendocument.presentation"})
_add("epub", "document", {"application/epub+zip"})
_add("zip", "archive", set(ZIP_DERIVED))
_add("jar", "executable", {"application/java-archive", "application/zip"})
_add("apk", "executable", {"application/vnd.android.package-archive", "application/zip"})
_add("gz tgz", "archive", {"application/gzip"})
_add("bz2", "archive", {"application/x-bzip2"})
_add("xz", "archive", {"application/x-xz"})
_add("tar", "archive", {"application/x-tar"})
_add("7z", "archive", {"application/x-7z-compressed"})
_add("rar", "archive", {"application/vnd.rar"})
_add("cab", "archive", {"application/vnd.ms-cab-compressed"})
_add("deb", "archive", {"application/x-archive"})
_add("rpm", "archive", {"application/x-rpm"})
_add("exe dll sys scr com ocx cpl", "executable", {"application/vnd.microsoft.portable-executable"})
_add("elf so ko o", "executable", {"application/x-elf"})
_add("lnk", "executable", {"application/x-ms-shortcut"})
_add("class", "executable", {"application/java-vm"})
_add("pcap cap", "capture", {"application/vnd.tcpdump.pcap", "application/x-pcapng"})
_add("pcapng", "capture", {"application/x-pcapng", "application/vnd.tcpdump.pcap"})
_add("sqlite sqlite3 db3", "database", {"application/vnd.sqlite3"})
_add("evtx", "database", {"application/x-windows-evtx"})
_add("mp3", "audio", {"audio/mpeg"})
_add("wav", "audio", {"audio/wav"})
_add("flac", "audio", {"audio/flac"})
_add("ogg oga", "audio", {"audio/ogg"})
_add("mp4 m4v m4a mov", "video", {"video/mp4"})
_add("mkv webm", "video", {"video/x-matroska"})
_add("avi", "video", {"video/x-msvideo"})
_add("e01 ex01", "disk", {"application/x-ewf"})
_add("vmdk", "disk", {"application/x-vmdk"})
_add("qcow qcow2", "disk", {"application/x-qcow2"})
_add("iso", "disk", {"application/x-iso9660-image"})
_add("dmp mdmp", "memory", {"application/x-dmp"})
_add(
    "txt log csv tsv md ini cfg conf json xml html htm css js mjs py sh bash bat cmd ps1 vbs yml yaml sql php rb pl eml",
    "text",
    set(TEXTLIKE),
)

EXECUTABLE_EXTS = {"exe", "scr", "com", "bat", "cmd", "js", "vbs", "ps1", "jar", "msi", "lnk", "dll", "sh", "php", "pif", "cpl"}
DOCUMENT_EXTS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif", "rtf", "csv", "zip"}
_BIDI = {"\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069", "\u200e", "\u200f"}
_RISK_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3}


@dataclass
class Mismatch:
    is_mismatch: bool = False
    severity: str = "none"  # none | low | medium | high
    message: str = ""


@dataclass
class Analysis:
    detection: Detection
    extension: str
    mismatch: Mismatch
    entropy: float | None
    flags: list[str] = field(default_factory=list)
    risk_level: str = "none"
    extra: dict = field(default_factory=dict)


def sanitize_filename(raw: str) -> str:
    """Make an uploader-supplied name safe to *display and store as text*.

    It is never used to build a filesystem path (stored files get random names).
    """
    name = unicodedata.normalize("NFC", str(raw or ""))
    name = name.replace("\\", "/").split("/")[-1]
    # Keep the evidence name faithful but harmless: invisible/control characters (for
    # example the right-to-left override U+202E) are shown as visible \\uXXXX text, so
    # they can neither be lost nor used to disguise the real extension on screen.
    name = "".join(ch if (ch.isprintable() or ch == " ") else f"\\u{ord(ch):04x}" for ch in name)
    name = name.strip().strip(".")
    if len(name) > 255:
        stem, dot, ext = name.rpartition(".")
        name = (stem[: 250 - len(ext)] + dot + ext) if dot and len(ext) < 20 else name[:255]
    return name or "unnamed"


def file_extension(name: str) -> str:
    base = name.rsplit("/", 1)[-1]
    if "." not in base.strip("."):
        return ""
    return base.rsplit(".", 1)[-1].lower()[:20]


def check_extension(ext: str, detection: Detection) -> Mismatch:
    """Compare the claimed extension with the detected content type."""
    if not ext:
        return Mismatch(False, "none", "")
    rule = _EXT_RULES.get(ext)
    if rule is None:
        if detection.is_executable and ext not in EXECUTABLE_EXTS:
            return Mismatch(True, "high", f"Unrecognised extension '.{ext}' but the content is: {detection.label}.")
        return Mismatch(False, "none", "")
    ext_kind, acceptable = rule
    if detection.mime in acceptable:
        return Mismatch(False, "none", "")
    if detection.is_executable and ext_kind != "executable":
        severity = "high"
    elif detection.kind == ext_kind:
        severity = "low"
    else:
        severity = "medium"
    return Mismatch(True, severity, f"Extension '.{ext}' suggests a {ext_kind} file but the content is: {detection.label}.")


def shannon_entropy(path, limit: int = ENTROPY_BYTES) -> float | None:
    counts: Counter = Counter()
    total = 0
    with open(path, "rb") as handle:
        while total < limit:
            chunk = handle.read(min(1024 * 1024, limit - total))
            if not chunk:
                break
            counts.update(chunk)
            total += len(chunk)
    if not total:
        return None
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 3)


def _read(path, n: int) -> bytes:
    with open(path, "rb") as handle:
        return handle.read(n)


def _png_dims(head: bytes):
    if len(head) >= 24 and head[12:16] == b"IHDR":
        return int.from_bytes(head[16:20], "big"), int.from_bytes(head[20:24], "big")


def _gif_dims(head: bytes):
    if len(head) >= 10:
        return int.from_bytes(head[6:8], "little"), int.from_bytes(head[8:10], "little")


def _jpeg_dims(path):
    data = _read(path, 256 * 1024)
    i = 2
    while i + 9 < len(data):
        if data[i] != 0xFF:
            i += 1
            continue
        marker = data[i + 1]
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            i += 2
            continue
        length = int.from_bytes(data[i + 2 : i + 4], "big")
        if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
            return int.from_bytes(data[i + 7 : i + 9], "big"), int.from_bytes(data[i + 5 : i + 7], "big")
        if length < 2:
            break
        i += 2 + length
    return None


def _extra_and_flags(path, detection: Detection) -> tuple[dict, list[tuple[str, str]]]:
    """Format-specific facts and (severity, message) flags."""
    extra: dict = {}
    flags: list[tuple[str, str]] = []
    head = _read(path, 64 * 1024)
    mime = detection.mime

    if mime == "image/png" and (dims := _png_dims(head)):
        extra["dimensions"] = f"{dims[0]} x {dims[1]}"
    elif mime == "image/gif" and (dims := _gif_dims(head)):
        extra["dimensions"] = f"{dims[0]} x {dims[1]}"
    elif mime == "image/jpeg" and (dims := _jpeg_dims(path)):
        extra["dimensions"] = f"{dims[0]} x {dims[1]}"
    elif mime == "application/pdf":
        match = re.match(rb"%PDF-(\d\.\d)", head)
        if match:
            extra["pdf_version"] = match.group(1).decode()
        body = _read(path, MAX_SCAN_BYTES)
        found = [t.decode() for t in (b"/JavaScript", b"/JS", b"/Launch", b"/OpenAction", b"/EmbeddedFile") if t in body]
        if found:
            extra["pdf_keywords"] = found
            flags.append(("medium", "PDF contains active-content keywords: " + ", ".join(found) + " (indicator only, not proof of malice)."))
    elif mime in ZIP_DERIVED:
        if "entries" in detection.details:
            extra["zip_entries"] = detection.details["entries"]
        if detection.details.get("damaged"):
            flags.append(("low", "ZIP structure is damaged or truncated."))
        else:
            import zipfile

            try:
                with zipfile.ZipFile(path) as archive:
                    names = archive.namelist()[:10000]
                if any(n.startswith(("/", "\\")) or ".." in n.replace("\\", "/").split("/") for n in names):
                    flags.append(("medium", "Archive contains entry names with absolute paths or '..' (path-traversal pattern)."))
                if any(n.lower().endswith("vbaproject.bin") for n in names):
                    flags.append(("medium", "Document contains a VBA macro project."))
            except Exception:  # noqa: BLE001 - damaged archives are already flagged
                pass
    elif mime == "image/svg+xml":
        body = _read(path, MAX_SCAN_BYTES).lower()
        if b"<script" in body or b"onload=" in body:
            flags.append(("medium", "SVG contains script content."))
    return extra, flags


def analyze_file(path, display_name: str, claimed_mime: str = "") -> Analysis:
    """Analyse a (working copy of a) file. Never executes it."""
    detection = detect_file(path)
    ext = file_extension(display_name)
    mismatch = check_extension(ext, detection)
    entropy = shannon_entropy(path)
    extra, format_flags = _extra_and_flags(path, detection)
    flags: list[tuple[str, str]] = list(format_flags)

    if mismatch.is_mismatch:
        flags.append((mismatch.severity, "Extension/content mismatch: " + mismatch.message))
    if os.path.getsize(path) == 0:
        flags.append(("low", "The file is empty."))
    if entropy is not None and entropy >= 7.5 and detection.kind not in ("archive", "image", "audio", "video", "disk"):
        flags.append(("low", f"Very high entropy ({entropy}) suggests the content is encrypted or compressed."))

    parts = display_name.lower().split(".")
    if len(parts) >= 3 and parts[-1] in EXECUTABLE_EXTS and parts[-2] in DOCUMENT_EXTS:
        flags.append(("high", f"Double extension '.{parts[-2]}.{parts[-1]}' is a common disguise for executables."))
    if any(ch in _BIDI for ch in display_name) or re.search(r"\\u(202[a-e]|206[6-9]|200[ef])", display_name, re.I):
        flags.append(("high", "File name contains Unicode direction-control characters that can disguise the real extension."))
    if claimed_mime and claimed_mime != "application/octet-stream" and claimed_mime != detection.mime:
        compatible = claimed_mime in TEXTLIKE and detection.mime in TEXTLIKE
        if not compatible:
            flags.append(("low", f"Browser-reported type ({claimed_mime}) differs from detected type ({detection.mime})."))

    risk = "none"
    for severity, _ in flags:
        if _RISK_ORDER[severity] > _RISK_ORDER[risk]:
            risk = severity
    return Analysis(
        detection=detection,
        extension=ext,
        mismatch=mismatch,
        entropy=entropy,
        flags=[message for _, message in flags],
        risk_level=risk,
        extra=extra,
    )
