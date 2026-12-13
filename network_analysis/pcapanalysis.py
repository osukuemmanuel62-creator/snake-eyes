"""Summarise a packet capture with explicit resource limits (standard library only).

Only metadata is collected: addresses, ports, protocols, sizes, times and DNS query
names. Payload content (passwords, page bodies, files) is never extracted or stored.
"""

from __future__ import annotations

import os
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import rules
from .pcapparse import SUPPORTED_LINKS, PcapError, decode_packet, open_reader
from .rules import NetFinding

APP_PORTS = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP",
    80: "HTTP", 110: "POP3", 123: "NTP", 135: "MSRPC", 137: "NetBIOS", 138: "NetBIOS", 139: "SMB", 143: "IMAP",
    161: "SNMP", 162: "SNMP", 389: "LDAP", 443: "HTTPS/TLS", 445: "SMB", 465: "SMTPS", 514: "Syslog", 587: "SMTP",
    636: "LDAPS", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1900: "SSDP", 3306: "MySQL", 3389: "RDP", 5353: "mDNS",
    5432: "PostgreSQL", 5900: "VNC", 8080: "HTTP-alt", 8443: "HTTPS-alt",
}
CLEARTEXT_RULES = [r for r in rules.SERVICE_RULES if r.cleartext]


@dataclass(frozen=True)
class PcapLimits:
    max_bytes: int = 50 * 1024 * 1024
    max_packets: int = 200_000
    max_conversations: int = 5000
    max_hosts: int = 10_000
    max_seconds: float = 30.0
    timeline_buckets: int = 40


@dataclass
class Conversation:
    proto: str
    a: str
    b: str
    a_port: int | None
    b_port: int | None
    packets: int = 0
    bytes: int = 0
    first: float = 0.0
    last: float = 0.0
    acked: bool = False  # a TCP packet with the ACK flag was seen, i.e. more than unanswered SYNs


@dataclass
class PcapResult:
    format: str = ""
    total_packets: int = 0
    analysed_packets: int = 0
    total_bytes: int = 0
    first_ts: float | None = None
    last_ts: float | None = None
    link_types: Counter = field(default_factory=Counter)
    protocols: Counter = field(default_factory=Counter)
    applications: Counter = field(default_factory=Counter)
    top_talkers: list[dict] = field(default_factory=list)
    conversations: list[Conversation] = field(default_factory=list)
    dns_queries: list[dict] = field(default_factory=list)
    timeline: list[dict] = field(default_factory=list)
    unique_hosts: int = 0
    malformed: int = 0
    unsupported: int = 0
    warnings: list[str] = field(default_factory=list)
    truncated: bool = False
    findings: list[NetFinding] = field(default_factory=list)


def iso(ts: float | None) -> str | None:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat() if ts is not None else None


def analyze_pcap(path, limits: PcapLimits | None = None) -> PcapResult:
    limits = limits or PcapLimits()
    result = PcapResult()
    started = time.monotonic()

    try:
        handle = open(path, "rb")
    except OSError:
        raise PcapError("The file could not be read.") from None
    with handle:
        if os.fstat(handle.fileno()).st_size > limits.max_bytes:
            raise PcapError(f"The file is larger than the {limits.max_bytes // (1024 * 1024)} MB limit.")
        state, packets = open_reader(handle)
        result.format = state.format

        hosts: dict[str, list[int]] = {}  # ip -> [pkts_out, bytes_out, pkts_in, bytes_in]
        convs: dict[tuple, Conversation] = {}
        syn_targets: dict[str, set] = {}
        ping_targets: dict[str, set] = {}
        arp_requests: Counter = Counter()
        dns: Counter = Counter()
        seconds: Counter = Counter()
        skipped_hosts = skipped_convs = False

        for pkt in packets:
            result.total_packets += 1
            if result.total_packets > limits.max_packets:
                result.total_packets -= 1
                result.truncated = True
                result.warnings.append(f"Only the first {limits.max_packets} packets were analysed.")
                break
            if time.monotonic() - started > limits.max_seconds:
                result.total_packets -= 1
                result.truncated = True
                result.warnings.append(f"Analysis stopped after {limits.max_seconds:.0f} seconds; the capture is only partly analysed.")
                break

            result.total_bytes += pkt.original
            ts = pkt.timestamp
            result.first_ts = ts if result.first_ts is None else min(result.first_ts, ts)
            result.last_ts = ts if result.last_ts is None else max(result.last_ts, ts)
            result.link_types[pkt.linktype] += 1
            if len(seconds) < 200_000 or int(ts) in seconds:
                seconds[int(ts)] += 1

            if pkt.linktype not in SUPPORTED_LINKS:
                result.unsupported += 1
                continue
            d = decode_packet(pkt.data, pkt.linktype)
            if d.malformed:
                result.malformed += 1
            result.analysed_packets += 1
            result.protocols[d.proto if d.network != "other" else "OTHER"] += 1

            for name, qtype in d.dns_queries:
                if len(dns) < 5000 or (name, qtype) in dns:
                    dns[(name, qtype)] += 1

            if d.network == "other" or not d.src:
                continue

            for ip, out in ((d.src, True), (d.dst, False)):
                row = hosts.get(ip)
                if row is None:
                    if len(hosts) >= limits.max_hosts:
                        skipped_hosts = True
                        continue
                    row = hosts[ip] = [0, 0, 0, 0]
                row[0 if out else 2] += 1
                row[1 if out else 3] += pkt.original

            if d.proto in ("TCP", "UDP"):
                label = APP_PORTS.get(d.dport) or APP_PORTS.get(d.sport)
                if label:
                    result.applications[label] += 1

            if d.sport is not None:
                forward = (d.proto, d.src, d.sport, d.dst, d.dport)
                backward = (d.proto, d.dst, d.dport, d.src, d.sport)
            else:
                forward = (d.proto, d.src, None, d.dst, None)
                backward = (d.proto, d.dst, None, d.src, None)
            conv = convs.get(forward) or convs.get(backward)
            if conv is None:
                if len(convs) >= limits.max_conversations:
                    skipped_convs = True
                else:
                    conv = convs[forward] = Conversation(d.proto, d.src, d.dst, d.sport, d.dport, first=ts, last=ts)
            if conv is not None:
                conv.packets += 1
                conv.bytes += pkt.original
                conv.first, conv.last = min(conv.first, ts), max(conv.last, ts)
                if d.proto == "TCP" and d.tcp_flags & 0x10:
                    conv.acked = True

            if d.proto == "TCP" and d.tcp_flags & 0x12 == 0x02 and d.dport is not None:  # SYN without ACK
                targets = syn_targets.setdefault(d.src, set()) if (d.src in syn_targets or len(syn_targets) < 500) else None
                if targets is not None and len(targets) < 2000:
                    targets.add((d.dst, d.dport))
            elif d.proto == "ICMP" and d.icmp_type == 8:
                targets = ping_targets.setdefault(d.src, set()) if (d.src in ping_targets or len(ping_targets) < 500) else None
                if targets is not None and len(targets) < 2000:
                    targets.add(d.dst)
            elif d.proto == "ARP" and d.arp_request:
                arp_requests[d.src] += 1

        result.warnings.extend(state.warnings)
        if skipped_hosts:
            result.warnings.append(f"More than {limits.max_hosts} distinct hosts: totals are for the first {limits.max_hosts} only.")
        if skipped_convs:
            result.warnings.append(f"More than {limits.max_conversations} conversations: only the first {limits.max_conversations} are listed.")
        if state.corrupt:
            result.truncated = True

    if result.total_packets == 0:
        raise PcapError("The capture contains no packets.")
    if result.unsupported:
        result.warnings.append(f"{result.unsupported} packet(s) use a link type that is not supported and were counted but not decoded.")
    if result.malformed:
        result.warnings.append(f"{result.malformed} packet(s) were malformed or truncated.")

    result.unique_hosts = len(hosts)
    result.top_talkers = [
        {"ip": ip, "packets_out": r[0], "bytes_out": r[1], "packets_in": r[2], "bytes_in": r[3]}
        for ip, r in sorted(hosts.items(), key=lambda kv: -(kv[1][1] + kv[1][3]))[:25]
    ]
    result.conversations = sorted(convs.values(), key=lambda c: -c.bytes)
    result.dns_queries = [{"name": n, "qtype": t, "count": c} for (n, t), c in dns.most_common(50)]
    result.timeline = _timeline(seconds, result, limits.timeline_buckets)
    result.findings = _findings(convs, syn_targets, ping_targets, arp_requests)
    return result


def _timeline(seconds: Counter, result: PcapResult, buckets: int) -> list[dict]:
    if not seconds or result.first_ts is None:
        return []
    start, end = int(result.first_ts), int(result.last_ts)
    span = max(1, end - start + 1)
    n = max(1, min(buckets, span))
    width = span / n
    counts = [0] * n
    for sec, count in seconds.items():
        counts[min(n - 1, int((sec - start) / width))] += count
    return [{"start": iso(start + i * width), "packets": c} for i, c in enumerate(counts)]


def _findings(convs, syn_targets, ping_targets, arp_requests) -> list[NetFinding]:
    findings: list[NetFinding] = []
    for rule in CLEARTEXT_RULES:  # cleartext protocols seen on the wire, matched by well-known port
        seen = []
        for c in convs.values():
            if c.proto == "TCP" and c.acked and (c.b_port in rule.tcp or c.a_port in rule.tcp):
                seen.append(c)
            elif c.proto == "UDP" and (c.b_port in rule.udp or c.a_port in rule.udp):
                seen.append(c)
        if seen:
            seen.sort(key=lambda c: -c.packets)
            examples = "; ".join(f"{c.a}:{c.a_port} <-> {c.b}:{c.b_port} ({c.packets} packets)" for c in seen[:5])
            more = f" and {len(seen) - 5} more" if len(seen) > 5 else ""
            findings.append(NetFinding(
                rule.id, f"{rule.title}: traffic observed", rule.severity, rule.id,
                f"{len(seen)} conversation(s) on the well-known port, {sum(c.packets for c in seen)} packets. Examples: {examples}{more}.",
                rule.rationale + " Traffic was identified by port number only; the content was not inspected.", rule.recommendation))

    for src, targets in syn_targets.items():
        if len(targets) >= rules.SYN_SCAN_TARGETS:
            g = rules.GENERIC_RULES["pcap.scan.syn"]
            findings.append(NetFinding("pcap.scan.syn", g["title"], g["severity"], src,
                                       f"{src} sent SYN packets without ACK to {len(targets)} distinct address/port pairs on {len({t[0] for t in targets})} host(s).",
                                       g["rationale"], g["recommendation"], src))
    for src, targets in ping_targets.items():
        if len(targets) >= rules.PING_SWEEP_TARGETS:
            g = rules.GENERIC_RULES["pcap.scan.ping"]
            findings.append(NetFinding("pcap.scan.ping", g["title"], g["severity"], src,
                                       f"{src} sent ICMP echo requests to {len(targets)} distinct hosts.", g["rationale"], g["recommendation"], src))
    for src, count in arp_requests.items():
        if count >= rules.ARP_SCAN_REQUESTS:
            g = rules.GENERIC_RULES["pcap.scan.arp"]
            findings.append(NetFinding("pcap.scan.arp", g["title"], g["severity"], src,
                                       f"{src} sent {count} ARP requests.", g["rationale"], g["recommendation"], src))
    findings.sort(key=lambda f: (-f.severity, f.rule_id, f.subject))
    return findings
