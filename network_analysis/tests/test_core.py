"""Unit tests for the network-analysis core: Nmap XML, PCAP/PCAPNG, rules (no Django, no network)."""

import os
import random
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from network_analysis import rules, samplegen as g
from network_analysis.nmapxml import NmapLimits, NmapParseError, parse_nmap_xml
from network_analysis.pcapanalysis import PcapLimits, analyze_pcap
from network_analysis.pcapparse import PcapError, decode_packet

ROOT = Path(__file__).resolve().parents[2]


class TempCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def file(self, name, data):
        path = self.dir / name
        path.write_bytes(data if isinstance(data, bytes) else data.encode())
        return path


# ------------------------------------------------------------------ Nmap XML
class NmapParserTests(TempCase):
    def parse(self, xml=g.NMAP_XML, **limits):
        return parse_nmap_xml(self.file("scan.xml", xml), NmapLimits(**limits) if limits else None)

    def test_parses_a_normal_nmap_file(self):
        run = self.parse()
        self.assertEqual((run.scanner, run.version, run.hosts_up, run.hosts_down, run.hosts_total), ("nmap", "7.94", 2, 1, 3))
        self.assertEqual((run.start.year, run.elapsed), (2023, 42.1))
        self.assertEqual(len(run.hosts), 3)
        web = run.hosts[0]
        self.assertEqual((web.address, web.hostname, web.mac, web.vendor, web.os_name, web.os_accuracy),
                         ("192.0.2.10", "web01.example.test", "02:00:00:00:00:10", "Example Corp", "Linux 5.X", 95))
        ssh = next(p for p in web.ports if p.port == 22)
        self.assertEqual((ssh.protocol, ssh.state, ssh.service, ssh.product, ssh.version), ("tcp", "open", "ssh", "OpenSSH", "9.2"))
        self.assertEqual(ssh.cpe, ["cpe:/a:openbsd:openssh:9.2"])
        self.assertEqual(next(p for p in web.ports if p.port == 21).scripts[0].id, "ftp-anon")
        self.assertEqual(run.hosts[2].state, "down")

    def test_stylesheet_instruction_is_ignored_not_fetched(self):
        self.assertTrue(self.parse().hosts)

    def test_xxe_external_entity_is_rejected(self):
        xml = '<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><nmaprun scanner="&xxe;"></nmaprun>'
        with self.assertRaisesRegex(NmapParseError, "entities|DOCTYPE"):
            self.parse(xml)

    def test_billion_laughs_is_rejected(self):
        xml = ('<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">'
               '<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]><nmaprun scanner="&c;"></nmaprun>')
        with self.assertRaises(NmapParseError):
            self.parse(xml)

    def test_doctype_with_system_or_public_is_rejected(self):
        for dt in ('<!DOCTYPE nmaprun SYSTEM "http://evil.test/x.dtd">', '<!DOCTYPE nmaprun PUBLIC "-//X//EN" "http://evil.test/x.dtd">'):
            with self.subTest(dt=dt), self.assertRaises(NmapParseError):
                self.parse(f'<?xml version="1.0"?>{dt}<nmaprun></nmaprun>')

    def test_plain_doctype_is_allowed(self):
        self.assertEqual(self.parse('<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun scanner="nmap"></nmaprun>').hosts, [])

    def test_non_nmap_xml_is_rejected(self):
        with self.assertRaisesRegex(NmapParseError, "not an Nmap"):
            self.parse("<html><body>hi</body></html>")

    def test_not_xml_and_malformed_xml(self):
        for data in ("hello world", "<nmaprun><host></nmaprun>", "<nmaprun"):
            with self.subTest(data=data), self.assertRaises(NmapParseError):
                self.parse(data)

    def test_empty_file(self):
        with self.assertRaisesRegex(NmapParseError, "empty"):
            self.parse("   ")

    def test_utf16_and_unknown_encodings_are_rejected(self):
        path = self.file("u16.xml", '<?xml version="1.0"?><nmaprun/>'.encode("utf-16"))
        with self.assertRaisesRegex(NmapParseError, "UTF-8"):
            parse_nmap_xml(path)
        with self.assertRaisesRegex(NmapParseError, "encoding"):
            self.parse('<?xml version="1.0" encoding="UTF-7"?><nmaprun/>')
        self.assertEqual(self.parse('<?xml version="1.0" encoding="ISO-8859-1"?><nmaprun/>').hosts, [])

    def test_size_limit(self):
        with self.assertRaisesRegex(NmapParseError, "larger than"):
            self.parse(max_bytes=100)

    def test_depth_limit(self):
        with self.assertRaisesRegex(NmapParseError, "deeply"):
            self.parse("<nmaprun>" + "<a>" * 30 + "</a>" * 30 + "</nmaprun>")

    def test_host_limit_truncates_instead_of_failing(self):
        run = self.parse(max_hosts=2)
        self.assertEqual((len(run.hosts), run.truncated), (2, True))
        self.assertTrue(any("first 2 hosts" in w for w in run.warnings))

    def test_port_limits(self):
        run = self.parse(max_ports_per_host=2)
        self.assertEqual(len(run.hosts[0].ports), 2)
        self.assertTrue(run.truncated)
        self.assertTrue(self.parse(max_ports_total=3).truncated)

    def test_invalid_values_are_ignored_safely(self):
        xml = ('<nmaprun scanner="nmap" start="notanumber"><host><status state="up"/><address addr="999.1.1.1" addrtype="ipv4"/>'
               '<address addr="192.0.2.5" addrtype="ipv4"/><ports><port protocol="tcp" portid="70000"><state state="open"/></port>'
               '<port protocol="evil" portid="80"><state state="open"/></port><port protocol="tcp" portid="abc"><state state="open"/></port>'
               '<port protocol="tcp" portid="8080"><state state="open"/><service name="http"/></port></ports></host></nmaprun>')
        run = self.parse(xml)
        self.assertIsNone(run.start)
        host = run.hosts[0]
        self.assertEqual((host.address, [p.port for p in host.ports]), ("192.0.2.5", [8080]))
        self.assertTrue(any("not valid" in w for w in run.warnings))

    def test_host_without_a_usable_address_is_skipped(self):
        self.assertEqual(self.parse('<nmaprun><host><status state="up"/></host></nmaprun>').hosts, [])

    def test_long_strings_are_clipped(self):
        xml = ('<nmaprun><host><status state="up"/><address addr="192.0.2.5" addrtype="ipv4"/>'
               f'<ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" product="{"P" * 500}"/></port></ports></host></nmaprun>')
        self.assertEqual(len(self.parse(xml).hosts[0].ports[0].product), 100)

    def test_ipv6_host(self):
        run = self.parse('<nmaprun><host><status state="up"/><address addr="2001:db8::1" addrtype="ipv6"/></host></nmaprun>')
        self.assertEqual((run.hosts[0].address, run.hosts[0].addr_type), ("2001:db8::1", "ipv6"))

    def test_html_in_values_stays_text(self):
        xml = '<nmaprun><host><status state="up"/><address addr="192.0.2.5" addrtype="ipv4"/><hostnames><hostname name="&lt;script&gt;x&lt;/script&gt;"/></hostnames></host></nmaprun>'
        self.assertEqual(self.parse(xml).hosts[0].hostname, "<script>x</script>")  # escaping is the template's job


# ------------------------------------------------------------------ rules
class RuleTests(TempCase):
    def test_service_matching_by_port_and_name(self):
        self.assertEqual(rules.match_service_rule("tcp", 23, "").id, "svc.telnet")
        self.assertEqual(rules.match_service_rule("tcp", 2323, "telnet").id, "svc.telnet")
        self.assertEqual(rules.match_service_rule("udp", 161, "snmp").id, "svc.snmp")
        self.assertIsNone(rules.match_service_rule("tcp", 161, ""))
        self.assertIsNone(rules.match_service_rule("tcp", 4444, "unknown"))
        self.assertEqual(rules.match_service_rule("tcp", 2375, "").severity, rules.CRITICAL)

    def test_every_rule_is_documented(self):
        rows = rules.rule_catalog()
        for row in rows:
            for key in ("id", "title", "severity", "match", "rationale", "recommendation", "applies_to"):
                self.assertTrue(row[key], (row["id"], key))
        ids = [r["id"] for r in rows]
        self.assertEqual(len(ids), len(set(ids)))

    def test_nmap_findings_only_for_open_ports_on_up_hosts(self):
        findings = rules.nmap_findings(parse_nmap_xml(self.file("s.xml", g.NMAP_XML)).hosts)
        subjects = {(f.rule_id, f.subject) for f in findings}
        self.assertIn(("svc.telnet", "192.0.2.10:23/tcp"), subjects)
        self.assertIn(("script.ftp_anon", "192.0.2.10:21/tcp"), subjects)
        self.assertIn(("svc.redis", "192.0.2.10:6379/tcp"), subjects)
        self.assertIn(("svc.smb", "192.0.2.20:445/tcp"), subjects)
        self.assertIn(("svc.rdp", "192.0.2.20:3389/tcp"), subjects)
        self.assertNotIn("svc.mysql", {f.rule_id for f in findings})  # port 3306 is closed
        self.assertTrue(all(f.rationale and f.recommendation and f.evidence and f.host for f in findings))
        severities = [f.severity for f in findings]
        self.assertEqual(severities, sorted(severities, reverse=True))

    def test_attack_surface_rule(self):
        ports = "".join(f'<port protocol="tcp" portid="{p}"><state state="open"/></port>' for p in range(9000, 9025))
        xml = f'<nmaprun><host><status state="up"/><address addr="192.0.2.9" addrtype="ipv4"/><ports>{ports}</ports></host></nmaprun>'
        found = rules.nmap_findings(parse_nmap_xml(self.file("a.xml", xml)).hosts)
        self.assertIn("net.attack_surface", {f.rule_id for f in found})


# ------------------------------------------------------------------ PCAP
def web_session():
    return [g.eth_tcp("10.0.0.5", "10.0.0.9", 50000, 80, 0x02), g.eth_tcp("10.0.0.9", "10.0.0.5", 80, 50000, 0x12),
            g.eth_tcp("10.0.0.5", "10.0.0.9", 50000, 80, 0x18, b"GET / HTTP/1.1\r\n\r\n"),
            g.eth_udp("10.0.0.5", "10.0.0.1", 53001, 53, g.dns_query("Example.Test"))]


class PcapReaderTests(TempCase):
    def analyze(self, packets=None, name="a.pcap", writer=g.write_pcap, **kw):
        path = self.dir / name
        writer(path, packets if packets is not None else web_session(), **kw)
        return analyze_pcap(path)

    def test_basic_summary(self):
        r = self.analyze()
        self.assertEqual((r.format, r.total_packets, r.unique_hosts, r.malformed), ("pcap", 4, 3, 0))
        self.assertEqual((r.protocols["TCP"], r.protocols["UDP"]), (3, 1))
        self.assertEqual((r.applications["HTTP"], r.applications["DNS"]), (3, 1))
        self.assertAlmostEqual(r.last_ts - r.first_ts, 1.5, places=3)
        tcp = next(c for c in r.conversations if c.proto == "TCP")
        self.assertEqual((tcp.packets, tcp.a_port, tcp.b_port), (3, 50000, 80))  # both directions merged
        self.assertEqual(r.dns_queries, [{"name": "example.test", "qtype": 1, "count": 1}])

    def test_all_container_variants_give_the_same_answer(self):
        base = self.analyze()
        variants = [dict(writer=g.write_pcap, big=True), dict(writer=g.write_pcap, nano=True), dict(writer=g.write_pcap, big=True, nano=True),
                    dict(writer=g.write_pcapng), dict(writer=g.write_pcapng, big=True), dict(writer=g.write_pcapng, tsresol=9), dict(writer=g.write_pcapng, tsresol=3)]
        for i, kw in enumerate(variants):
            with self.subTest(**{k: v for k, v in kw.items() if k != "writer"}):
                r = self.analyze(name=f"v{i}", **kw)
                self.assertEqual((r.total_packets, r.unique_hosts, dict(r.protocols)), (base.total_packets, base.unique_hosts, dict(base.protocols)))
                self.assertAlmostEqual(r.first_ts, 1_700_000_000.0, places=2)
                self.assertAlmostEqual(r.last_ts - r.first_ts, 1.5, places=2)

    def test_pcapng_format_name(self):
        self.assertEqual(self.analyze(writer=g.write_pcapng).format, "pcapng")

    def test_vlan_ipv6_arp_icmp(self):
        pkts = [g.ethernet(g.ipv4("10.0.0.5", "10.0.0.9", 6, g.tcp(1234, 443, 0x02)), vlan=100),
                g.ipv6_udp("2001:db8::1", "2001:db8::2", 5000, 5353),
                g.arp_request("10.0.0.5", "10.0.0.1"), g.eth_icmp("10.0.0.5", "10.0.0.9")]
        r = self.analyze(pkts)
        self.assertEqual((r.protocols["TCP"], r.protocols["UDP"], r.protocols["ARP"], r.protocols["ICMP"]), (1, 1, 1, 1))
        self.assertIn("2001:db8::1", {t["ip"] for t in r.top_talkers})
        self.assertEqual(r.malformed, 0)

    def test_other_link_types(self):
        ip = g.ipv4("10.0.0.5", "10.0.0.9", 17, g.udp(1, 2))
        for linktype, pkt in [(101, ip), (228, ip), (113, b"\x00" * 14 + b"\x08\x00" + ip), (0, struct.pack("<I", 2) + ip)]:
            with self.subTest(linktype=linktype):
                r = self.analyze([pkt], linktype=linktype, name=f"l{linktype}")
                self.assertEqual((r.protocols["UDP"], r.unsupported), (1, 0))

    def test_unsupported_link_type_is_counted_not_decoded(self):
        r = self.analyze([b"\x00" * 40], linktype=127)
        self.assertEqual((r.unsupported, r.analysed_packets), (1, 0))
        self.assertTrue(any("link type" in w for w in r.warnings))

    def test_nonfirst_fragment_has_no_ports(self):
        r = self.analyze([g.ethernet(g.ipv4("10.0.0.5", "10.0.0.9", 17, b"\xff" * 20, frag_offset=10))])
        self.assertEqual((r.protocols["UDP"], r.malformed), (1, 0))

    def test_dns_responses_and_garbage_are_ignored(self):
        pkts = [g.eth_udp("10.0.0.1", "10.0.0.5", 53, 53001, g.dns_query("a.test", response=True)),
                g.eth_udp("10.0.0.5", "10.0.0.1", 53001, 53, b"\x00\x01\xff\xff" * 10),
                g.eth_udp("10.0.0.5", "10.0.0.1", 53001, 53, b"short")]
        self.assertEqual(self.analyze(pkts).dns_queries, [])

    def test_dns_compression_loop_does_not_hang(self):
        loop = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 1, 1)
        self.assertEqual(self.analyze([g.eth_udp("10.0.0.5", "10.0.0.1", 53001, 53, loop)]).dns_queries, [])

    # ---- hostile / broken files ----
    def test_not_a_capture(self):
        for data in (b"", b"abc", b"hello world, definitely not a pcap" * 5, b"\x1f\x8b\x08\x00" + b"\x00" * 20, b"MZ\x90\x00" * 10):
            with self.subTest(data=data[:6]), self.assertRaises(PcapError):
                analyze_pcap(self.file("x.pcap", data))

    def test_header_only_capture_has_no_packets(self):
        path = self.dir / "empty.pcap"
        g.write_pcap(path, [])
        with self.assertRaisesRegex(PcapError, "no packets"):
            analyze_pcap(path)

    def test_truncated_capture_is_analysed_up_to_the_damage(self):
        path = self.dir / "t.pcap"
        g.write_pcap(path, web_session())
        data = path.read_bytes()
        for cut in (len(data) - 5, len(data) - 70):
            self.file("cut.pcap", data[:cut])
            r = analyze_pcap(self.dir / "cut.pcap")
            self.assertTrue(r.truncated)
            self.assertGreaterEqual(r.total_packets, 2)
            self.assertTrue(any("truncated" in w for w in r.warnings))

    def test_impossible_record_length_stops_parsing(self):
        path = self.dir / "bad.pcap"
        g.write_pcap(path, web_session())
        data = bytearray(path.read_bytes())
        data[24 + 8 : 24 + 12] = struct.pack("<I", 0x7FFFFFFF)
        self.file("bad.pcap", bytes(data))
        with self.assertRaises(PcapError):
            analyze_pcap(self.dir / "bad.pcap")

    def test_malformed_packets_are_counted(self):
        r = self.analyze([g.ethernet(b"\x45\x00\x00"), b"\x00" * 5, g.eth_tcp("10.0.0.5", "10.0.0.9", 1, 2)])
        self.assertEqual((r.malformed, r.protocols["TCP"]), (2, 1))

    def test_random_bytes_after_a_valid_header_never_crash(self):
        rng = random.Random(1234)
        for _ in range(200):
            body = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 400)))
            for header in (b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00" + b"\x00" * 8 + struct.pack("<II", 65535, 1), b"\x0a\x0d\x0d\x0a"):
                try:
                    analyze_pcap(self.file("fuzz.bin", header + body))
                except PcapError:
                    pass  # a clean rejection is fine; any other exception fails the test

    def test_random_packet_contents_never_crash_the_decoder(self):
        rng = random.Random(99)
        for _ in range(3000):
            data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 120)))
            for linktype in (1, 0, 101, 113, 276):
                decode_packet(data, linktype)

    def test_pcapng_malformed_blocks(self):
        good = self.dir / "g.pcapng"
        g.write_pcapng(good, web_session())
        bad_len = bytearray(good.read_bytes())
        bad_len[28 + 4 : 28 + 8] = struct.pack("<I", 7)  # block length not a multiple of 4
        self.file("b1.pcapng", bytes(bad_len))
        with self.assertRaises(PcapError):
            analyze_pcap(self.dir / "b1.pcapng")
        self.file("b2.pcapng", b"\x0a\x0d\x0d\x0a\x1c\x00\x00\x00\xde\xad\xbe\xef" + b"\x00" * 20)
        with self.assertRaises(PcapError):
            analyze_pcap(self.dir / "b2.pcapng")

    # ---- limits ----
    def test_packet_limit_truncates(self):
        path = self.dir / "many.pcap"
        g.write_pcap(path, [g.eth_udp("10.0.0.5", "10.0.0.9", 1, 2)] * 50)
        r = analyze_pcap(path, PcapLimits(max_packets=10))
        self.assertEqual((r.total_packets, r.truncated), (10, True))
        self.assertTrue(any("first 10 packets" in w for w in r.warnings))

    def test_file_size_limit(self):
        path = self.dir / "s.pcap"
        g.write_pcap(path, web_session())
        with self.assertRaisesRegex(PcapError, "larger than"):
            analyze_pcap(path, PcapLimits(max_bytes=50))

    def test_conversation_and_host_caps(self):
        path = self.dir / "c.pcap"
        g.write_pcap(path, [g.eth_udp("10.0.0.5", f"10.0.1.{i + 1}", 1000 + i, 2000) for i in range(30)])
        r = analyze_pcap(path, PcapLimits(max_conversations=5, max_hosts=3))
        self.assertEqual((len(r.conversations), r.unique_hosts), (5, 3))
        self.assertTrue(any("conversations" in w for w in r.warnings))
        self.assertTrue(any("distinct hosts" in w for w in r.warnings))

    def test_time_limit(self):
        path = self.dir / "t.pcap"
        g.write_pcap(path, [g.eth_udp("10.0.0.5", "10.0.0.9", 1, 2)] * 20)
        with self.assertRaisesRegex(PcapError, "no packets"):  # stopped before the first packet was counted
            analyze_pcap(path, PcapLimits(max_seconds=-1))

    def test_timeline_adds_up(self):
        r = self.analyze([g.eth_udp("10.0.0.5", "10.0.0.9", 1, 2)] * 100, step=0.2)
        self.assertEqual(sum(b["packets"] for b in r.timeline), 100)
        self.assertLessEqual(len(r.timeline), 40)

    def test_payload_is_never_collected(self):
        r = self.analyze([g.eth_tcp("10.0.0.5", "10.0.0.9", 50000, 21, 0x18, b"USER admin\r\nPASS hunter2")])
        self.assertNotIn("hunter2", repr(r.__dict__))


class PcapFindingTests(TempCase):
    def analyze(self, packets):
        path = self.dir / "f.pcap"
        g.write_pcap(path, packets)
        return analyze_pcap(path)

    def ids(self, r):
        return {f.rule_id for f in r.findings}

    def test_cleartext_protocols_are_flagged_with_evidence(self):
        r = self.analyze([g.eth_tcp("10.0.0.5", "10.0.0.9", 50000, 23, 0x18, b"x"), g.eth_tcp("10.0.0.5", "10.0.0.9", 50001, 21, 0x18, b"x"),
                          g.eth_udp("10.0.0.5", "10.0.0.9", 50002, 161, b"x"), g.eth_tcp("10.0.0.5", "10.0.0.9", 50003, 443, 0x18, b"x")])
        self.assertEqual(self.ids(r), {"svc.telnet", "svc.ftp", "svc.snmp"})  # HTTPS is not flagged
        telnet = next(f for f in r.findings if f.rule_id == "svc.telnet")
        self.assertIn("10.0.0.5:50000 <-> 10.0.0.9:23", telnet.evidence)
        self.assertIn("port number only", telnet.rationale)

    def test_syn_scan_detected_at_threshold(self):
        scan = lambda n: [g.eth_tcp("198.51.100.7", "10.0.0.9", 40000, p, 0x02) for p in range(1, n + 1)]  # noqa: E731
        self.assertIn("pcap.scan.syn", self.ids(self.analyze(scan(rules.SYN_SCAN_TARGETS))))
        self.assertNotIn("pcap.scan.syn", self.ids(self.analyze(scan(rules.SYN_SCAN_TARGETS - 1))))

    def test_unanswered_syns_to_a_cleartext_port_are_not_reported_as_cleartext_traffic(self):
        scan = [g.eth_tcp("198.51.100.7", "10.0.0.9", 40000, p, 0x02) for p in (21, 23, 25, 80, 110)]
        r = self.analyze(scan)
        self.assertEqual(self.ids(r), set())  # five SYNs are not a scan and nothing was established
        established = scan + [g.eth_tcp("10.0.0.9", "198.51.100.7", 23, 40000, 0x12)]  # the telnet port answers (SYN+ACK)
        self.assertEqual(self.ids(self.analyze(established)), {"svc.telnet"})

    def test_syn_ack_replies_are_not_scans(self):
        replies = [g.eth_tcp("10.0.0.9", "198.51.100.7", 80 + i, 40000, 0x12) for i in range(60)]
        self.assertNotIn("pcap.scan.syn", self.ids(self.analyze(replies)))

    def test_ping_sweep_and_arp_scan(self):
        sweep = [g.eth_icmp("10.0.0.5", f"10.0.1.{n}") for n in range(1, rules.PING_SWEEP_TARGETS + 1)]
        self.assertIn("pcap.scan.ping", self.ids(self.analyze(sweep)))
        arp = [g.arp_request("10.0.0.5", f"10.0.0.{n % 250 + 1}") for n in range(rules.ARP_SCAN_REQUESTS)]
        self.assertIn("pcap.scan.arp", self.ids(self.analyze(arp)))
        self.assertEqual(self.analyze([g.eth_icmp("10.0.0.5", "10.0.0.9")]).findings, [])

    def test_sample_files_produce_expected_findings(self):
        subprocess.run([sys.executable, str(ROOT / "scripts" / "make_samples.py")], check=True, capture_output=True)
        r = analyze_pcap(ROOT / "samples" / "sample.pcap")
        self.assertTrue({"pcap.scan.syn", "svc.telnet", "pcap.scan.ping"} <= self.ids(r))
        self.assertGreaterEqual(len(rules.nmap_findings(parse_nmap_xml(ROOT / "samples" / "sample_nmap.xml").hosts)), 5)


if __name__ == "__main__":
    unittest.main()
