"""Import workflow for Nmap XML and packet captures.

Imported files are untrusted. They are written to a private temporary directory, size-limited
and hashed while written, parsed with bounded parsers (never executed), and deleted afterwards.
Only parsed results are stored.
"""

from __future__ import annotations

import hashlib
import logging
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from django.conf import settings
from django.db import transaction

from audit import services as audit
from audit.models import AuditAction
from forensics import services as forensic_services
from forensics.metadata import sanitize_filename
from forensics.models import CustodyAction, EvidenceItem
from forensics.storage import StoredFileMissing

from . import rules
from .models import NetworkFinding, NetworkImport, NmapHost, NmapPort, PcapConversation
from .nmapxml import NmapLimits, NmapParseError, parse_nmap_xml
from .pcapanalysis import PcapLimits, analyze_pcap
from .pcapparse import PcapError

logger = logging.getLogger("snakeeyes.network")

ELIGIBLE_MIMES = ("application/xml", "text/plain", "application/vnd.tcpdump.pcap", "application/x-pcapng")
_PCAP_MAGICS = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a")


class ImportRejected(Exception):
    """The import was refused. The message is safe to show to users."""


def detect_kind(path) -> str | None:
    with open(path, "rb") as handle:
        head = handle.read(4096)
    if head[:4] in _PCAP_MAGICS:
        return NetworkImport.Kind.PCAP
    if b"<nmaprun" in head or head.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"<?xml"):
        return NetworkImport.Kind.NMAP
    return None


def _limit_text() -> str:
    return forensic_services.format_limit(settings.NETWORK_MAX_IMPORT_BYTES)


def eligible_evidence():
    return EvidenceItem.objects.filter(detected_mime__in=ELIGIBLE_MIMES, size__lte=settings.NETWORK_MAX_IMPORT_BYTES)


def _reject(request, user, name: str, reason: str) -> ImportRejected:
    audit.record(AuditAction.NETWORK_REJECTED, request=request, actor=user, target=name[:200], detail=reason)
    return ImportRejected(reason)


# ---- entry points ---------------------------------------------------------------
def import_upload(user, uploaded, *, case_reference: str = "", request=None) -> NetworkImport:
    name = sanitize_filename(uploaded.name)
    store = forensic_services.get_store()
    with tempfile.TemporaryDirectory(dir=store.work) as tmp:
        path = Path(tmp) / "upload.bin"
        digest, size = hashlib.sha256(), 0
        with open(path, "wb") as out:
            for chunk in uploaded.chunks():
                size += len(chunk)
                if size > settings.NETWORK_MAX_IMPORT_BYTES:
                    raise _reject(request, user, name, f"The file is larger than the {_limit_text()} import limit.")
                digest.update(chunk)
                out.write(chunk)
        if size == 0:
            raise _reject(request, user, name, "The file is empty.")
        return _import_path(user, path, name=name, size=size, sha256=digest.hexdigest(), source=NetworkImport.Source.UPLOAD,
                            evidence=None, case_reference=case_reference, request=request)


def import_from_evidence(user, item: EvidenceItem, *, case_reference: str = "", request=None) -> NetworkImport:
    if item.size > settings.NETWORK_MAX_IMPORT_BYTES:
        raise _reject(request, user, item.original_filename, f"The item is larger than the {_limit_text()} import limit.")
    store = forensic_services.get_store()
    try:
        with store.working_copy(item.stored_name) as copy:
            digest = hashlib.sha256()
            with open(copy, "rb") as handle:
                for block in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(block)
            if digest.hexdigest() != item.sha256:
                raise _reject(request, user, item.original_filename,
                              "The stored file no longer matches its recorded hash. Run an integrity check in the Evidence Vault first.")
            result = _import_path(user, copy, name=item.original_filename, size=item.size, sha256=item.sha256,
                                  source=NetworkImport.Source.VAULT, evidence=item,
                                  case_reference=case_reference or item.case_reference, request=request)
    except StoredFileMissing:
        raise _reject(request, user, item.original_filename, "The stored file could not be found.") from None
    forensic_services.record_custody(item, CustodyAction.NETWORK_ANALYZED, request=request, actor=user,
                                     detail=f"Parsed for network analysis as import {result.import_id} ({result.get_kind_display()}).")
    return result


# ---- parsing + saving -----------------------------------------------------------------
def _import_path(user, path, *, name, size, sha256, source, evidence, case_reference, request) -> NetworkImport:
    kind = detect_kind(path)
    if kind is None:
        raise _reject(request, user, name, "This does not look like an Nmap XML file or a PCAP/PCAPNG capture.")
    try:
        if kind == NetworkImport.Kind.NMAP:
            run = parse_nmap_xml(path, NmapLimits(max_bytes=settings.NETWORK_MAX_IMPORT_BYTES, max_hosts=settings.NETWORK_NMAP_MAX_HOSTS))
            return _save_nmap(user, run, name, size, sha256, source, evidence, case_reference, request)
        result = analyze_pcap(path, PcapLimits(max_bytes=settings.NETWORK_MAX_IMPORT_BYTES, max_packets=settings.NETWORK_PCAP_MAX_PACKETS,
                                               max_seconds=settings.NETWORK_PCAP_MAX_SECONDS))
        return _save_pcap(user, result, name, size, sha256, source, evidence, case_reference, request)
    except (NmapParseError, PcapError) as exc:
        raise _reject(request, user, name, str(exc)) from None
    except ImportRejected:
        raise
    except Exception:  # noqa: BLE001 - never leak internals about untrusted input
        logger.exception("Unexpected error while analysing an import")
        raise _reject(request, user, name, "The file could not be analysed. The error was logged.") from None


def _new_import(user, kind, name, size, sha256, source, evidence, case_reference, **extra) -> NetworkImport:
    return NetworkImport.objects.create(
        kind=kind, source=source, original_filename=name, size=size, sha256=sha256, evidence=evidence,
        case_reference=case_reference[:100], imported_by=user, imported_by_label=user.get_username(), **extra,
    )


def _save_findings(imp: NetworkImport, findings) -> None:
    NetworkFinding.objects.bulk_create(
        [NetworkFinding(network_import=imp, rule_id=f.rule_id, title=f.title, severity=f.severity, host=f.host[:64],
                        subject=f.subject[:200], evidence=f.evidence[:2000], rationale=f.rationale, recommendation=f.recommendation)
         for f in findings[:2000]]
    )


def _service_counts(run) -> list[dict]:
    counts: dict[str, int] = {}
    for h in run.hosts:
        for p in h.ports:
            if p.state == "open":
                key = p.service or "unidentified"
                counts[key] = counts.get(key, 0) + 1
    return [{"service": k, "count": v} for k, v in sorted(counts.items(), key=lambda kv: -kv[1])[:20]]


def _save_nmap(user, run, name, size, sha256, source, evidence, case_reference, request) -> NetworkImport:
    findings = rules.nmap_findings(run.hosts)
    top: dict[str, int] = {}
    for f in findings:
        top[f.host] = max(top.get(f.host, -1), f.severity)
    up = sum(1 for h in run.hosts if h.state == "up")
    summary = {
        "hosts_in_file": len(run.hosts),
        "open_ports": sum(1 for h in run.hosts for p in h.ports if p.state == "open"),
        "services": _service_counts(run),
    }
    with transaction.atomic():
        imp = _new_import(user, NetworkImport.Kind.NMAP, name, size, sha256, source, evidence, case_reference,
                          truncated=run.truncated, warnings=run.warnings, summary=summary, scan_args=run.args,
                          scanner_version=run.version, scan_started=run.start, scan_finished=run.end,
                          hosts_up=run.hosts_up if run.hosts_up is not None else up,
                          hosts_down=run.hosts_down if run.hosts_down is not None else len(run.hosts) - up)
        for h in run.hosts:
            host = NmapHost.objects.create(
                network_import=imp, address=h.address, addr_type=h.addr_type, state=h.state, hostname=h.hostname, mac=h.mac,
                vendor=h.vendor, os_name=h.os_name, os_accuracy=h.os_accuracy,
                open_ports=sum(1 for p in h.ports if p.state == "open"), top_severity=top.get(h.address, -1))
            NmapPort.objects.bulk_create(
                [NmapPort(host=host, port=p.port, protocol=p.protocol, state=p.state, reason=p.reason, service=p.service, product=p.product,
                          version=p.version, extrainfo=p.extrainfo, tunnel=p.tunnel, cpe=p.cpe,
                          scripts=[{"id": s.id, "output": s.output} for s in p.scripts]) for p in h.ports], batch_size=500)
        _save_findings(imp, findings)
    audit.record(AuditAction.NETWORK_IMPORTED, request=request, actor=user, target=imp.import_id,
                 detail=f"Nmap XML '{name}': {len(run.hosts)} host(s), {len(findings)} finding(s)")
    return imp


def _dt(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc) if ts is not None else None


def _save_pcap(user, result, name, size, sha256, source, evidence, case_reference, request) -> NetworkImport:
    summary = {
        "protocols": [{"name": k, "packets": v, "pct": round(v * 100 / max(1, result.analysed_packets), 1)} for k, v in result.protocols.most_common()],
        "applications": [{"name": k, "packets": v} for k, v in result.applications.most_common(15)],
        "top_talkers": result.top_talkers,
        "dns_queries": result.dns_queries,
        "timeline": result.timeline,
        "link_types": {str(k): v for k, v in result.link_types.items()},
        "unique_hosts": result.unique_hosts,
        "analysed_packets": result.analysed_packets,
        "malformed": result.malformed,
        "unsupported": result.unsupported,
        "conversation_count": len(result.conversations),
    }
    with transaction.atomic():
        imp = _new_import(user, NetworkImport.Kind.PCAP, name, size, sha256, source, evidence, case_reference,
                          truncated=result.truncated, warnings=result.warnings, summary=summary, capture_format=result.format,
                          first_packet=_dt(result.first_ts), last_packet=_dt(result.last_ts),
                          packet_count=result.total_packets, byte_count=result.total_bytes)
        PcapConversation.objects.bulk_create(
            [PcapConversation(network_import=imp, proto=c.proto, a_ip=c.a, b_ip=c.b, a_port=c.a_port, b_port=c.b_port, packets=c.packets,
                              bytes=c.bytes, first_seen=_dt(c.first), last_seen=_dt(c.last)) for c in result.conversations], batch_size=500)
        _save_findings(imp, result.findings)
    audit.record(AuditAction.NETWORK_IMPORTED, request=request, actor=user, target=imp.import_id,
                 detail=f"Packet capture '{name}': {result.total_packets} packet(s), {len(result.findings)} finding(s)")
    return imp
