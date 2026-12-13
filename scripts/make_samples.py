#!/usr/bin/env python3
"""Generate SYNTHETIC sample files for trying the Network Analysis importers.

    python scripts/make_samples.py      # writes samples/sample_nmap.xml and samples/sample.pcap

The data is fabricated (documentation address ranges 192.0.2.0/24 and 198.51.100.0/24). It does
not describe any real network. Standard library only.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from network_analysis import samplegen as g  # noqa: E402


def main() -> None:
    out = ROOT / "samples"
    out.mkdir(exist_ok=True)
    (out / "sample_nmap.xml").write_text(g.NMAP_XML, encoding="utf-8")

    packets = []
    scanner, victim, client, dns_server = "198.51.100.77", "192.0.2.10", "192.0.2.50", "192.0.2.53"
    for port in range(1, 41):  # a SYN scan
        packets.append(g.eth_tcp(scanner, victim, 40000, port, 0x02))
    packets += [g.eth_tcp(client, victim, 51000, 23, 0x18, b"x" * 20) for _ in range(3)]  # telnet-like traffic
    packets += [g.eth_tcp(client, victim, 51001, 443, 0x18, b"x" * 100) for _ in range(5)]
    for name in ("example.test", "updates.example.test", "example.test"):
        packets.append(g.eth_udp(client, dns_server, 53000, 53, g.dns_query(name)))
    packets += [g.eth_icmp(client, f"192.0.2.{n}") for n in range(100, 125)]  # a small ping sweep
    g.write_pcap(out / "sample.pcap", packets)
    print(f"Wrote {out / 'sample_nmap.xml'} and {out / 'sample.pcap'} (synthetic data).")


if __name__ == "__main__":
    main()
