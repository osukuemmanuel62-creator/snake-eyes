"""Bounded PCAP / PCAPNG reader and packet decoder (standard library only).

Why not Scapy: a full dissector library is a large attack surface for untrusted files and
is hard to bound. This module reads only what the analysis needs (headers and DNS query
names), never payload content, with explicit limits on every length it reads. It is
deliberately conservative: anything it cannot decode is counted, never guessed.

Supported: classic pcap (micro/nanosecond, either byte order) and pcapng (Section Header,
Interface Description incl. if_tsresol, Enhanced and Simple Packet blocks). Link layers:
Ethernet (with VLAN), Linux cooked (SLL, SLL2), BSD loopback, raw IPv4/IPv6.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from typing import BinaryIO, Iterator

MAX_PACKET_BYTES = 262144 + 64  # larger captured lengths are treated as corruption
MAX_BLOCK_BYTES = 4 * 1024 * 1024
LINK_ETHERNET, LINK_NULL, LINK_RAW, LINK_SLL, LINK_IPV4, LINK_IPV6, LINK_SLL2 = 1, 0, 101, 113, 228, 229, 276
SUPPORTED_LINKS = {LINK_ETHERNET, LINK_NULL, LINK_RAW, LINK_SLL, LINK_IPV4, LINK_IPV6, LINK_SLL2}

_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}


class PcapError(ValueError):
    """The file is not a usable capture. The message is safe to show to users."""


@dataclass
class RawPacket:
    timestamp: float
    captured: int
    original: int
    linktype: int
    data: bytes


@dataclass
class ReaderState:
    format: str = ""
    warnings: list[str] = field(default_factory=list)
    corrupt: bool = False


def _read_exact(handle: BinaryIO, n: int) -> bytes | None:
    data = handle.read(n)
    return data if len(data) == n else None


def open_reader(handle: BinaryIO) -> tuple[ReaderState, Iterator[RawPacket]]:
    """Inspect the header and return (state, packet iterator)."""
    magic = handle.read(4)
    if len(magic) < 4:
        raise PcapError("The file is too short to be a packet capture.")
    state = ReaderState()
    if magic[:2] == b"\x1f\x8b":
        raise PcapError("Compressed captures are not supported. Decompress the file first.")
    if magic in _PCAP_MAGICS:
        state.format = "pcap"
        return state, _iter_pcap(handle, magic, state)
    if magic == b"\x0a\x0d\x0d\x0a":
        state.format = "pcapng"
        return state, _iter_pcapng(handle, state)
    raise PcapError("This is not a PCAP or PCAPNG file (unrecognised file signature).")


# ---- classic pcap -------------------------------------------------------------
def _iter_pcap(handle: BinaryIO, magic: bytes, state: ReaderState) -> Iterator[RawPacket]:
    endian, resolution = _PCAP_MAGICS[magic]
    header = _read_exact(handle, 20)
    if header is None:
        raise PcapError("The capture header is truncated.")
    _vmaj, _vmin, _zone, _sig, snaplen, network = struct.unpack(endian + "HHiIII", header)
    linktype = network & 0x0FFFFFFF
    record = struct.Struct(endian + "IIII")
    while True:
        raw = handle.read(16)
        if not raw:
            return
        if len(raw) < 16:
            state.corrupt = True
            state.warnings.append("The capture ends with a truncated packet header.")
            return
        ts_sec, ts_frac, incl_len, orig_len = record.unpack(raw)
        if incl_len > MAX_PACKET_BYTES or (snaplen and incl_len > max(snaplen, 65535) + 64):
            state.corrupt = True
            state.warnings.append("A packet record has an impossible length; the rest of the file was ignored.")
            return
        data = handle.read(incl_len)
        if len(data) < incl_len:
            state.corrupt = True
            state.warnings.append("The capture ends with a truncated packet.")
            return
        yield RawPacket(ts_sec + ts_frac * resolution, incl_len, orig_len, linktype, data)


# ---- pcapng ---------------------------------------------------------------------
def _iter_pcapng(handle: BinaryIO, state: ReaderState) -> Iterator[RawPacket]:
    endian = None
    interfaces: list[tuple[int, float, int]] = []  # (linktype, seconds per tick, snaplen)
    first = True
    while True:
        # The very first block type (the section header signature) was already consumed.
        head = b"\x0a\x0d\x0d\x0a" + (handle.read(4) or b"") if first else handle.read(8)
        first = False
        if not head:
            return
        if len(head) < 8:
            state.corrupt = True
            state.warnings.append("The capture ends with a truncated block header.")
            return
        block_type = head[:4]
        if block_type == b"\x0a\x0d\x0d\x0a":  # Section Header Block: byte order is inside
            bom_raw = _read_exact(handle, 4)
            if bom_raw is None:
                raise PcapError("The section header is truncated.")
            if bom_raw == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom_raw == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise PcapError("The PCAPNG byte-order marker is invalid.")
            (total,) = struct.unpack(endian + "I", head[4:8])
            if total < 28 or total % 4 or total > MAX_BLOCK_BYTES:
                raise PcapError("The PCAPNG section header is malformed.")
            if _read_exact(handle, total - 12) is None:
                raise PcapError("The section header is truncated.")
            interfaces = []
            continue
        if endian is None:
            raise PcapError("PCAPNG file does not start with a section header.")
        btype = struct.unpack(endian + "I", block_type)[0]
        (total,) = struct.unpack(endian + "I", head[4:8])
        if total < 12 or total % 4 or total > MAX_BLOCK_BYTES:
            state.corrupt = True
            state.warnings.append("A PCAPNG block has an impossible length; the rest of the file was ignored.")
            return
        body = handle.read(total - 8)
        if len(body) < total - 8:
            state.corrupt = True
            state.warnings.append("The capture ends with a truncated block.")
            return
        body = body[:-4]  # drop the repeated trailing length

        if btype == 1:  # Interface Description Block
            if len(body) < 8:
                state.warnings.append("An interface block was too short and was ignored.")
                continue
            linktype, _res, snaplen = struct.unpack(endian + "HHI", body[:8])
            tick = 1e-6
            options, pos = body[8:], 0
            while pos + 4 <= len(options):
                code, length = struct.unpack(endian + "HH", options[pos : pos + 4])
                if code == 0:
                    break
                value = options[pos + 4 : pos + 4 + length]
                if code == 9 and len(value) == 1:  # if_tsresol
                    raw = value[0]
                    tick = 2.0 ** -(raw & 0x7F) if raw & 0x80 else 10.0 ** -(raw & 0x7F)
                pos += 4 + ((length + 3) & ~3)
            interfaces.append((linktype, tick, snaplen))
        elif btype == 6:  # Enhanced Packet Block
            if len(body) < 20:
                state.warnings.append("A packet block was too short and was ignored.")
                continue
            iface, ts_high, ts_low, caplen, origlen = struct.unpack(endian + "IIIII", body[:20])
            if iface >= len(interfaces) or caplen > MAX_PACKET_BYTES or 20 + caplen > len(body):
                state.warnings.append("A packet block referenced an unknown interface or had a bad length and was skipped.")
                continue
            linktype, tick, _snap = interfaces[iface]
            ticks = (ts_high << 32) | ts_low
            yield RawPacket(ticks * tick, caplen, origlen, linktype, body[20 : 20 + caplen])
        elif btype == 3:  # Simple Packet Block
            if not interfaces or len(body) < 4:
                continue
            (origlen,) = struct.unpack(endian + "I", body[:4])
            linktype, _tick, snaplen = interfaces[0]
            caplen = min(origlen, len(body) - 4, snaplen or MAX_PACKET_BYTES)
            yield RawPacket(0.0, caplen, origlen, linktype, body[4 : 4 + caplen])
        # all other block types (statistics, name resolution, comments) are skipped


# ---- packet decoding --------------------------------------------------------------
@dataclass
class Decoded:
    network: str = "other"  # ipv4 ipv6 arp other
    src: str = ""
    dst: str = ""
    proto: str = "OTHER"  # TCP UDP ICMP ICMPv6 ARP OTHER
    sport: int | None = None
    dport: int | None = None
    tcp_flags: int = 0
    icmp_type: int | None = None
    arp_request: bool = False
    dns_queries: list[tuple[str, int]] = field(default_factory=list)
    malformed: bool = False


_EXT_HEADERS = {0, 43, 60}  # hop-by-hop, routing, destination options


def _ip4(b: bytes) -> str:
    return socket.inet_ntoa(b)


def _ip6(b: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET6, b)


def decode_packet(data: bytes, linktype: int) -> Decoded:
    d = Decoded()
    try:
        if linktype == LINK_ETHERNET:
            if len(data) < 14:
                d.malformed = True
                return d
            ethertype, off = struct.unpack("!H", data[12:14])[0], 14
            for _ in range(2):  # up to two VLAN tags
                if ethertype in (0x8100, 0x88A8) and len(data) >= off + 4:
                    ethertype = struct.unpack("!H", data[off + 2 : off + 4])[0]
                    off += 4
            return _decode_network(d, data, off, ethertype)
        if linktype == LINK_SLL and len(data) >= 16:
            return _decode_network(d, data, 16, struct.unpack("!H", data[14:16])[0])
        if linktype == LINK_SLL2 and len(data) >= 20:
            return _decode_network(d, data, 20, struct.unpack("!H", data[0:2])[0])
        if linktype == LINK_NULL and len(data) >= 4:
            family = int.from_bytes(data[:4], "little")
            if family > 0xFFFF:
                family = int.from_bytes(data[:4], "big")
            return _decode_network(d, data, 4, 0x0800 if family == 2 else 0x86DD if family in (10, 23, 24, 28, 30) else 0)
        if linktype in (LINK_RAW, LINK_IPV4, LINK_IPV6) and data:
            version = data[0] >> 4
            return _decode_network(d, data, 0, 0x0800 if version == 4 else 0x86DD if version == 6 else 0)
    except (struct.error, IndexError, ValueError, OSError):
        d.malformed = True
    return d


def _decode_network(d: Decoded, data: bytes, off: int, ethertype: int) -> Decoded:
    if ethertype == 0x0800:
        return _decode_ipv4(d, data, off)
    if ethertype == 0x86DD:
        return _decode_ipv6(d, data, off)
    if ethertype == 0x0806:
        d.network, d.proto = "arp", "ARP"
        if len(data) >= off + 28:
            d.arp_request = struct.unpack("!H", data[off + 6 : off + 8])[0] == 1
            d.src, d.dst = _ip4(data[off + 14 : off + 18]), _ip4(data[off + 24 : off + 28])
        else:
            d.malformed = True
        return d
    d.network = "other"
    return d


def _decode_ipv4(d: Decoded, data: bytes, off: int) -> Decoded:
    d.network = "ipv4"
    if len(data) < off + 20:
        d.malformed = True
        return d
    ihl = (data[off] & 0x0F) * 4
    if data[off] >> 4 != 4 or ihl < 20 or len(data) < off + ihl:
        d.malformed = True
        return d
    proto = data[off + 9]
    frag = struct.unpack("!H", data[off + 6 : off + 8])[0] & 0x1FFF
    d.src, d.dst = _ip4(data[off + 12 : off + 16]), _ip4(data[off + 16 : off + 20])
    if frag:  # not the first fragment: no transport header here
        d.proto = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto, "OTHER")
        return d
    return _decode_transport(d, data, off + ihl, proto)


def _decode_ipv6(d: Decoded, data: bytes, off: int) -> Decoded:
    d.network = "ipv6"
    if len(data) < off + 40 or data[off] >> 4 != 6:
        d.malformed = True
        return d
    nxt = data[off + 6]
    d.src, d.dst = _ip6(data[off + 8 : off + 24]), _ip6(data[off + 24 : off + 40])
    pos = off + 40
    for _ in range(8):
        if nxt in _EXT_HEADERS and len(data) >= pos + 8:
            nxt, pos = data[pos], pos + (data[pos + 1] + 1) * 8
        elif nxt == 44:  # fragment header
            if len(data) < pos + 8:
                d.malformed = True
                return d
            offset = struct.unpack("!H", data[pos + 2 : pos + 4])[0] >> 3
            nxt, pos = data[pos], pos + 8
            if offset:
                return d
        else:
            break
    return _decode_transport(d, data, pos, nxt)


def _decode_transport(d: Decoded, data: bytes, off: int, proto: int) -> Decoded:
    if proto == 6:
        d.proto = "TCP"
        if len(data) < off + 14:
            d.malformed = True
            return d
        d.sport, d.dport = struct.unpack("!HH", data[off : off + 4])
        d.tcp_flags = data[off + 13]
        if 53 in (d.sport, d.dport):
            hdr = (data[off + 12] >> 4) * 4
            payload = data[off + hdr + 2 :] if hdr >= 20 else b""  # skip the 2-byte DNS-over-TCP length
            _decode_dns(d, payload)
    elif proto == 17:
        d.proto = "UDP"
        if len(data) < off + 8:
            d.malformed = True
            return d
        d.sport, d.dport = struct.unpack("!HH", data[off : off + 4])
        if 53 in (d.sport, d.dport):
            _decode_dns(d, data[off + 8 :])
    elif proto == 1:
        d.proto = "ICMP"
        if len(data) >= off + 2:
            d.icmp_type = data[off]
        else:
            d.malformed = True
    elif proto == 58:
        d.proto = "ICMPv6"
        if len(data) >= off + 2:
            d.icmp_type = data[off]
        else:
            d.malformed = True
    return d


def _dns_name(data: bytes, pos: int) -> tuple[str, int] | None:
    """Read a DNS name starting at pos. Returns (name, position after the name) or None."""
    labels, jumps, end, total = [], 0, None, 0
    while True:
        if pos >= len(data):
            return None
        length = data[pos]
        if length == 0:
            pos += 1
            break
        if length & 0xC0 == 0xC0:  # compression pointer
            if pos + 1 >= len(data):
                return None
            if end is None:
                end = pos + 2
            pos = ((length & 0x3F) << 8) | data[pos + 1]
            jumps += 1
            if jumps > 10:
                return None
            continue
        if length > 63 or pos + 1 + length > len(data):
            return None
        total += length + 1
        if total > 255:
            return None
        labels.append(data[pos + 1 : pos + 1 + length].decode("ascii", "replace").lower())
        pos += 1 + length
    return ".".join(labels), (end if end is not None else pos)


def _decode_dns(d: Decoded, payload: bytes) -> None:
    """Collect query names from DNS *queries* only (no answers, no other content)."""
    if len(payload) < 12:
        return
    flags = struct.unpack("!H", payload[2:4])[0]
    qdcount = struct.unpack("!H", payload[4:6])[0]
    if flags & 0x8000 or not 0 < qdcount <= 5:  # responses and odd counts are ignored
        return
    pos = 12
    for _ in range(qdcount):
        parsed = _dns_name(payload, pos)
        if parsed is None or parsed[1] + 4 > len(payload):
            return
        name, pos = parsed
        qtype = struct.unpack("!H", payload[pos : pos + 2])[0]
        pos += 4
        if name:
            d.dns_queries.append((name[:253], qtype))
