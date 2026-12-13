"""Exports of imported network analysis results (saved data only)."""

from __future__ import annotations

import csv
import io
import json

from django.conf import settings
from django.utils import timezone

from forensics.exports import csv_safe

from .models import NetworkImport
from .rules import SEVERITY_NAMES

NOTE = ("These results come from the imported file only. Rules flag risky *kinds* of exposure; they do not match software "
        "versions against vulnerability databases, and packet captures are analysed by headers and port numbers, never content.")


def build_summary(imp: NetworkImport) -> dict:
    data = {
        "generator": f"{settings.APP_NAME} {settings.APP_VERSION}",
        "generated_at": timezone.now().isoformat(),
        "note": NOTE,
        "import": {
            "id": imp.import_id, "kind": imp.get_kind_display(), "file": imp.original_filename, "size_bytes": imp.size,
            "sha256": imp.sha256, "source": imp.get_source_display(), "evidence_id": imp.evidence.evidence_id if imp.evidence else None,
            "imported_by": imp.imported_by_label, "imported_at": imp.created_at.isoformat(), "case_reference": imp.case_reference,
            "truncated": imp.truncated, "warnings": imp.warnings,
        },
        "findings": [
            {"severity": SEVERITY_NAMES[f.severity], "rule": f.rule_id, "title": f.title, "subject": f.subject,
             "evidence": f.evidence, "rationale": f.rationale, "recommendation": f.recommendation}
            for f in imp.findings.all()
        ],
    }
    if imp.kind == NetworkImport.Kind.NMAP:
        data["scan"] = {
            "command_line_as_recorded": imp.scan_args, "scanner_version": imp.scanner_version,
            "started": imp.scan_started.isoformat() if imp.scan_started else None,
            "finished": imp.scan_finished.isoformat() if imp.scan_finished else None,
            "hosts_up": imp.hosts_up, "hosts_down": imp.hosts_down, **imp.summary,
        }
        data["hosts"] = [
            {"address": h.address, "hostname": h.hostname, "state": h.state, "mac": h.mac, "vendor": h.vendor, "os": h.os_name,
             "ports": [{"port": p.port, "protocol": p.protocol, "state": p.state, "service": p.service, "product": p.product,
                        "version": p.version, "extrainfo": p.extrainfo} for p in h.ports.all()]}
            for h in imp.hosts.prefetch_related("ports")
        ]
    else:
        data["capture"] = {
            "format": imp.capture_format, "packets": imp.packet_count, "bytes": imp.byte_count,
            "first_packet": imp.first_packet.isoformat() if imp.first_packet else None,
            "last_packet": imp.last_packet.isoformat() if imp.last_packet else None, **imp.summary,
        }
        data["conversations"] = [
            {"protocol": c.proto, "a": c.a_ip, "a_port": c.a_port, "b": c.b_ip, "b_port": c.b_port, "packets": c.packets,
             "bytes": c.bytes, "first_seen": c.first_seen.isoformat(), "last_seen": c.last_seen.isoformat()}
            for c in imp.conversations.all()
        ]
    return data


def summary_json(imp: NetworkImport) -> str:
    return json.dumps(build_summary(imp), indent=2, ensure_ascii=False)


def table_csv(imp: NetworkImport) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    if imp.kind == NetworkImport.Kind.NMAP:
        writer.writerow(["address", "hostname", "host_state", "port", "protocol", "port_state", "service", "product", "version"])
        for h in imp.hosts.prefetch_related("ports"):
            ports = list(h.ports.all()) or [None]
            for p in ports:
                row = [h.address, h.hostname, h.state] + ([p.port, p.protocol, p.state, p.service, p.product, p.version] if p else ["", "", "", "", "", ""])
                writer.writerow([csv_safe(v) for v in row])
    else:
        writer.writerow(["protocol", "a_ip", "a_port", "b_ip", "b_port", "packets", "bytes", "first_seen", "last_seen"])
        for c in imp.conversations.all():
            writer.writerow([csv_safe(v) for v in (c.proto, c.a_ip, c.a_port, c.b_ip, c.b_port, c.packets, c.bytes, c.first_seen.isoformat(), c.last_seen.isoformat())])
    return buffer.getvalue()
