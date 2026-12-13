"""Builders for SYNTHETIC packets and capture files (standard library only).

Used by the automated tests and by ``scripts/make_samples.py`` so you can try the importers
without any real network data. Everything produced here is fake.
"""

from __future__ import annotations

import socket
import struct

MAC_A, MAC_B = b"\x02\x00\x00\x00\x00\x01", b"\x02\x00\x00\x00\x00\x02"


def ipv4(src: str, dst: str, proto: int, payload: bytes, frag_offset: int = 0) -> bytes:
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, frag_offset & 0x1FFF, 64, proto, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
    return header + payload


def tcp(sport: int, dport: int, flags: int = 0x02, payload: bytes = b"") -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 8192, 0, 0) + payload


def udp(sport: int, dport: int, payload: bytes = b"") -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def icmp_echo(request: bool = True) -> bytes:
    return struct.pack("!BBHHH", 8 if request else 0, 0, 0, 1, 1) + b"ping"


def dns_query(name: str, qtype: int = 1, response: bool = False) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    flags = 0x8180 if response else 0x0100
    return struct.pack("!HHHHHH", 0x1234, flags, 1, 0, 0, 0) + labels + struct.pack("!HH", qtype, 1)


def ethernet(payload: bytes, ethertype: int = 0x0800, vlan: int | None = None) -> bytes:
    if vlan is not None:
        return MAC_B + MAC_A + struct.pack("!HHH", 0x8100, vlan, ethertype) + payload
    return MAC_B + MAC_A + struct.pack("!H", ethertype) + payload


def arp_request(sender: str, target: str) -> bytes:
    body = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, MAC_A, socket.inet_aton(sender), b"\x00" * 6, socket.inet_aton(target))
    return ethernet(body, 0x0806)


def ipv6_udp(src: str, dst: str, sport: int, dport: int, payload: bytes = b"") -> bytes:
    body = udp(sport, dport, payload)
    header = struct.pack("!IHBB16s16s", 6 << 28, len(body), 17, 64, socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst))
    return ethernet(header + body, 0x86DD)


def eth_tcp(src, dst, sport, dport, flags=0x02, payload=b"") -> bytes:
    return ethernet(ipv4(src, dst, 6, tcp(sport, dport, flags, payload)))


def eth_udp(src, dst, sport, dport, payload=b"") -> bytes:
    return ethernet(ipv4(src, dst, 17, udp(sport, dport, payload)))


def eth_icmp(src, dst, request=True) -> bytes:
    return ethernet(ipv4(src, dst, 1, icmp_echo(request)))


def write_pcap(path, packets, *, linktype: int = 1, nano: bool = False, big: bool = False, start: float = 1_700_000_000.0, step: float = 0.5) -> None:
    """packets: list of bytes (or (timestamp, bytes))."""
    e = ">" if big else "<"
    magic = {(False, False): b"\xd4\xc3\xb2\xa1", (False, True): b"\x4d\x3c\xb2\xa1",
             (True, False): b"\xa1\xb2\xc3\xd4", (True, True): b"\xa1\xb2\x3c\x4d"}[(big, nano)]
    with open(path, "wb") as f:
        f.write(magic + struct.pack(e + "HHiIII", 2, 4, 0, 0, 65535, linktype))
        for i, item in enumerate(packets):
            ts, data = item if isinstance(item, tuple) else (start + i * step, item)
            sec = int(ts)
            frac = int(round((ts - sec) * (1e9 if nano else 1e6)))
            f.write(struct.pack(e + "IIII", sec, frac, len(data), len(data)) + data)


def _block(btype: int, body: bytes, e: str) -> bytes:
    pad = (-len(body)) % 4
    total = 12 + len(body) + pad
    return struct.pack(e + "II", btype, total) + body + b"\x00" * pad + struct.pack(e + "I", total)


def write_pcapng(path, packets, *, linktype: int = 1, big: bool = False, start: float = 1_700_000_000.0, step: float = 0.5, tsresol: int | None = None) -> None:
    e = ">" if big else "<"
    shb = _block(0x0A0D0D0A, struct.pack(e + "IHHq", 0x1A2B3C4D, 1, 0, -1), e)
    options = b""
    resol = 6 if tsresol is None else tsresol
    if tsresol is not None:
        options = struct.pack(e + "HH", 9, 1) + bytes([tsresol]) + b"\x00\x00\x00" + struct.pack(e + "HH", 0, 0)
    idb = _block(1, struct.pack(e + "HHI", linktype, 0, 65535) + options, e)
    out = shb + idb
    for i, item in enumerate(packets):
        ts, data = item if isinstance(item, tuple) else (start + i * step, item)
        ticks = int(round(ts * (10 ** resol)))
        out += _block(6, struct.pack(e + "IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(data), len(data)) + data, e)
    with open(path, "wb") as f:
        f.write(out)


NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/bin/../share/nmap/nmap.xsl" type="text/xsl"?>
<nmaprun scanner="nmap" args="nmap -sV -oX sample.xml 192.0.2.0/24" start="1700000000" version="7.94">
<host><status state="up" reason="syn-ack"/><address addr="192.0.2.10" addrtype="ipv4"/><address addr="02:00:00:00:00:10" addrtype="mac" vendor="Example Corp"/>
<hostnames><hostname name="web01.example.test" type="PTR"/></hostnames>
<ports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="9.2" method="probed"><cpe>cpe:/a:openbsd:openssh:9.2</cpe></service></port>
<port protocol="tcp" portid="23"><state state="open" reason="syn-ack"/><service name="telnet" method="table"/></port>
<port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/><service name="http" product="nginx" version="1.24.0"/><script id="http-title" output="Welcome to nginx!"/></port>
<port protocol="tcp" portid="21"><state state="open" reason="syn-ack"/><service name="ftp" product="vsftpd" version="3.0.3"/><script id="ftp-anon" output="Anonymous FTP login allowed (FTP code 230)"/></port>
<port protocol="tcp" portid="6379"><state state="open" reason="syn-ack"/><service name="redis" product="Redis key-value store"/></port>
<port protocol="tcp" portid="3306"><state state="closed" reason="reset"/><service name="mysql" method="table"/></port>
</ports>
<os><osmatch name="Linux 5.X" accuracy="95"/></os></host>
<host><status state="up" reason="arp-response"/><address addr="192.0.2.20" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="445"><state state="open" reason="syn-ack"/><service name="microsoft-ds"/></port>
<port protocol="tcp" portid="3389"><state state="open" reason="syn-ack"/><service name="ms-wbt-server"/></port></ports></host>
<host><status state="down" reason="no-response"/><address addr="192.0.2.30" addrtype="ipv4"/></host>
<runstats><finished time="1700000042" elapsed="42.1" summary="Nmap done"/><hosts up="2" down="1" total="3"/></runstats>
</nmaprun>
"""
