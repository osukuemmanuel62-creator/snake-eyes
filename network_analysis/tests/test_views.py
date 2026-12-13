"""Django integration tests for network analysis (imports, filters, rejections, access, exports)."""

import csv
import hashlib
import io
import json
import shutil
import tempfile
from pathlib import Path

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase, override_settings
from django.urls import reverse

from accounts.models import Role, User
from audit.models import AuditAction, AuditEvent
from forensics import services as forensic_services
from forensics.models import CustodyAction
from network_analysis import samplegen as g
from network_analysis.models import NetworkImport
from network_analysis.tests.test_core import web_session

PASSWORD = "Str0ng-Pass-Phrase!42"
NMAP = g.NMAP_XML.encode()


def make_user(name, role):
    return User.objects.create_user(name, password=PASSWORD, role=role)


def pcap_bytes(packets, writer=g.write_pcap, **kw):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "x.cap"
        writer(path, packets, **kw)
        return path.read_bytes()


def scan_packets():
    pk = [g.eth_tcp("198.51.100.77", "192.0.2.10", 40000, p, 0x02) for p in range(1, 31)]
    pk += [g.eth_tcp("192.0.2.50", "192.0.2.10", 51000, 23, 0x18, b"x") for _ in range(3)]
    pk += [g.eth_udp("192.0.2.50", "192.0.2.53", 53000, 53, g.dns_query("example.test"))]
    return pk


class NetworkTestCase(TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self._tmp, True)
        override = override_settings(EVIDENCE_ROOT=Path(self._tmp) / "vault")
        override.enable()
        self.addCleanup(override.disable)
        self.admin = make_user("admin1", Role.ADMIN)
        self.investigator = make_user("inv1", Role.INVESTIGATOR)
        self.reviewer = make_user("rev1", Role.REVIEWER)

    def post_import(self, name, data, user=None, confirm=True, **extra):
        if user:
            self.client.force_login(user)
        payload = {"file": SimpleUploadedFile(name, data), **extra}
        if confirm:
            payload["confirm"] = "on"
        return self.client.post(reverse("network_analysis:home"), payload)

    def import_nmap(self, data=NMAP, name="scan.xml"):
        self.post_import(name, data, user=self.investigator)
        return NetworkImport.objects.latest("id")

    def import_pcap(self, packets=None, name="cap.pcap", **kw):
        self.post_import(name, pcap_bytes(packets or scan_packets(), **kw), user=self.investigator)
        return NetworkImport.objects.latest("id")

    def leftovers(self):
        work = Path(self._tmp) / "vault" / "work"
        return list(work.iterdir()) if work.exists() else []


class NmapImportTests(NetworkTestCase):
    def test_import_stores_hosts_ports_and_findings_but_not_the_file(self):
        resp = self.post_import("scan.xml", NMAP, user=self.investigator, case_reference="CASE-9")
        imp = NetworkImport.objects.get()
        self.assertRedirects(resp, reverse("network_analysis:import_detail", args=[imp.pk]))
        self.assertEqual((imp.kind, imp.source, imp.sha256, imp.size, imp.case_reference),
                         ("nmap", "upload", hashlib.sha256(NMAP).hexdigest(), len(NMAP), "CASE-9"))
        self.assertEqual((imp.hosts_up, imp.hosts_down, imp.scanner_version, imp.scan_started.year), (2, 1, "7.94", 2023))
        self.assertEqual(imp.hosts.count(), 3)
        web = imp.hosts.get(address="192.0.2.10")
        self.assertEqual((web.hostname, web.open_ports, web.top_severity), ("web01.example.test", 5, 3))
        self.assertEqual(imp.hosts.get(address="192.0.2.20").top_severity, 2)
        self.assertEqual(imp.hosts.get(address="192.0.2.30").top_severity, -1)
        self.assertEqual(web.ports.count(), 6)
        rules = set(imp.findings.values_list("rule_id", flat=True))
        self.assertTrue({"svc.telnet", "script.ftp_anon", "svc.redis", "svc.smb", "svc.rdp"} <= rules)
        self.assertEqual(self.leftovers(), [])  # temporary copy removed
        self.assertTrue(AuditEvent.objects.filter(action=AuditAction.NETWORK_IMPORTED, target=imp.import_id).exists())

    def test_detail_page_filters(self):
        imp = self.import_nmap()
        self.client.force_login(self.reviewer)
        url = reverse("network_analysis:import_detail", args=[imp.pk])
        names = lambda **q: {h.address for h in self.client.get(url, q).context["hosts"]}  # noqa: E731
        self.assertEqual(len(names()), 3)
        self.assertEqual(names(q="telnet"), {"192.0.2.10"})
        self.assertEqual(names(q="3389"), {"192.0.2.20"})
        self.assertEqual(names(q="nginx"), {"192.0.2.10"})
        self.assertEqual(names(q="example corp"), {"192.0.2.10"})
        self.assertEqual(names(state="down"), {"192.0.2.30"})
        self.assertEqual(names(risk="3"), {"192.0.2.10"})
        self.assertEqual(names(risk="2"), {"192.0.2.10", "192.0.2.20"})
        self.assertEqual(self.client.get(url, {"risk": "x", "state": "'; DROP", "q": "'"}).status_code, 200)

    def test_host_detail_shows_ports_and_rule_explanations(self):
        imp = self.import_nmap()
        host = imp.hosts.get(address="192.0.2.10")
        self.client.force_login(self.reviewer)
        page = self.client.get(reverse("network_analysis:host_detail", args=[host.pk]))
        self.assertContains(page, "Telnet")
        self.assertContains(page, "Anonymous FTP login allowed")
        self.assertContains(page, "Recommendation")
        self.assertContains(page, "OpenSSH")

    def test_values_from_the_file_are_escaped_everywhere(self):
        xml = NMAP.replace(b"web01.example.test", b"&lt;img src=x onerror=alert(1)&gt;")
        imp = self.import_nmap(xml)
        host = imp.hosts.get(address="192.0.2.10")
        self.assertEqual(host.hostname, "<img src=x onerror=alert(1)>")
        urls = [reverse("network_analysis:import_detail", args=[imp.pk]), reverse("network_analysis:host_detail", args=[host.pk]),
                reverse("network_analysis:export_html", args=[imp.pk])]
        for url in urls:
            body = self.client.get(url).content.decode()
            self.assertNotIn("<img src=x", body, url)
        self.assertIn("&lt;img src=x", self.client.get(urls[1]).content.decode())

    def test_hostile_xml_is_rejected_and_nothing_is_saved(self):
        xxe = b'<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]><nmaprun scanner="&x;"/>'
        resp = self.post_import("evil.xml", xxe, user=self.investigator)
        self.assertContains(resp, "not allowed")
        self.assertEqual(NetworkImport.objects.count(), 0)
        self.assertTrue(AuditEvent.objects.filter(action=AuditAction.NETWORK_REJECTED, target="evil.xml").exists())
        self.assertEqual(self.leftovers(), [])

    def test_non_network_files_are_rejected(self):
        for name, data in (("notes.txt", b"just some text"), ("pic.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 30), ("x.pcap", b"\xd4\xc3\xb2\xa1")):
            resp = self.post_import(name, data, user=self.investigator)
            self.assertEqual(resp.status_code, 200, name)
        self.assertEqual(NetworkImport.objects.count(), 0)
        self.assertEqual(AuditEvent.objects.filter(action=AuditAction.NETWORK_REJECTED).count(), 3)

    @override_settings(NETWORK_MAX_IMPORT_BYTES=100)
    def test_import_size_limit(self):
        resp = self.post_import("scan.xml", NMAP, user=self.investigator)
        self.assertContains(resp, "import limit")
        self.assertEqual((NetworkImport.objects.count(), self.leftovers()), (0, []))

    @override_settings(NETWORK_NMAP_MAX_HOSTS=1)
    def test_host_limit_marks_import_partial(self):
        imp = self.import_nmap()
        self.assertEqual((imp.hosts.count(), imp.truncated), (1, True))
        self.client.force_login(self.reviewer)
        self.assertContains(self.client.get(reverse("network_analysis:home")), "Partial")


class PcapImportTests(NetworkTestCase):
    def test_pcap_import_summary_conversations_and_findings(self):
        raw = pcap_bytes(scan_packets())
        imp = self.import_pcap()
        self.assertEqual((imp.kind, imp.capture_format, imp.packet_count, imp.sha256), ("pcap", "pcap", 34, hashlib.sha256(raw).hexdigest()))
        self.assertEqual((imp.first_packet.year, imp.summary["unique_hosts"]), (2023, 4))
        self.assertEqual(imp.conversations.count(), 32)
        self.assertEqual(imp.conversations.filter(proto="UDP").count(), 1)
        rules = set(imp.findings.values_list("rule_id", flat=True))
        self.assertEqual(rules, {"pcap.scan.syn", "svc.telnet"})
        self.assertEqual(self.leftovers(), [])
        self.assertEqual(imp.summary["dns_queries"][0]["name"], "example.test")

    def test_pcapng_import(self):
        imp = self.import_pcap(writer=g.write_pcapng, name="cap.pcapng")
        self.assertEqual((imp.capture_format, imp.packet_count), ("pcapng", 34))

    def test_detail_page_and_conversation_filters(self):
        imp = self.import_pcap()
        self.client.force_login(self.reviewer)
        url = reverse("network_analysis:import_detail", args=[imp.pk])
        page = self.client.get(url)
        self.assertContains(page, "Possible SYN port scan")
        self.assertContains(page, "example.test")
        found = lambda **q: self.client.get(url, q).context["conversations"].paginator.count  # noqa: E731
        self.assertEqual(found(), 32)
        self.assertEqual(found(proto="UDP"), 1)
        self.assertEqual(found(q="198.51.100.77"), 30)
        self.assertEqual(found(q="23"), 2)  # a bare number means a port: the Telnet session and one scan probe
        self.assertEqual(found(proto="'; DROP"), 32)

    def test_corrupt_capture_is_rejected_cleanly(self):
        good = pcap_bytes(web_session())
        resp = self.post_import("bad.pcap", good[:30] + b"\xff" * 5, user=self.investigator)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(NetworkImport.objects.count(), 0)

    def test_truncated_capture_is_imported_as_partial(self):
        good = pcap_bytes(web_session())
        self.post_import("cut.pcap", good[:-20], user=self.investigator)
        imp = NetworkImport.objects.get()
        self.assertTrue(imp.truncated)
        self.assertTrue(any("truncated" in w for w in imp.warnings))

    @override_settings(NETWORK_PCAP_MAX_PACKETS=5)
    def test_packet_limit(self):
        imp = self.import_pcap()
        self.assertEqual((imp.packet_count, imp.truncated), (5, True))

    def test_no_payload_is_stored_anywhere(self):
        pk = [g.eth_tcp("10.0.0.5", "10.0.0.9", 50000, 21, 0x18, b"USER admin\r\nPASS hunter2")]
        imp = self.import_pcap(pk)
        dump = json.dumps(imp.summary) + "".join(f.evidence for f in imp.findings.all())
        self.assertNotIn("hunter2", dump)


class VaultSourceTests(NetworkTestCase):
    def evidence(self, name, data):
        from django.core.files.uploadedfile import SimpleUploadedFile as F

        return forensic_services.ingest_upload(self.investigator, F(name, data))

    def test_analyse_a_preserved_capture_from_the_vault(self):
        item = self.evidence("cap.pcap", pcap_bytes(scan_packets()))
        self.client.force_login(self.investigator)
        resp = self.client.post(reverse("network_analysis:home"), {"evidence": item.pk, "confirm": "on"})
        imp = NetworkImport.objects.get()
        self.assertRedirects(resp, reverse("network_analysis:import_detail", args=[imp.pk]))
        self.assertEqual((imp.source, imp.evidence, imp.sha256), ("vault", item, item.sha256))
        self.assertTrue(item.custody_events.filter(action=CustodyAction.NETWORK_ANALYZED).exists())
        self.assertTrue(forensic_services.chain_status(item)[0])
        self.assertContains(self.client.get(reverse("network_analysis:import_detail", args=[imp.pk])), item.evidence_id)

    def test_tampered_vault_item_is_refused(self):
        item = self.evidence("cap.pcap", pcap_bytes(scan_packets()))
        path = forensic_services.get_store().path_for(item.stored_name)
        path.chmod(0o600)
        path.write_bytes(path.read_bytes() + b"x")
        self.client.force_login(self.investigator)
        resp = self.client.post(reverse("network_analysis:home"), {"evidence": item.pk, "confirm": "on"})
        self.assertContains(resp, "no longer matches its recorded hash")
        self.assertEqual(NetworkImport.objects.count(), 0)

    def test_only_network_files_are_offered_from_the_vault(self):
        png = self.evidence("pic.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 40)
        self.client.force_login(self.investigator)
        resp = self.client.post(reverse("network_analysis:home"), {"evidence": png.pk, "confirm": "on"})
        self.assertTrue(resp.context["form"].errors.get("evidence"))
        self.assertEqual(NetworkImport.objects.count(), 0)

    def test_file_and_vault_item_together_or_neither_is_an_error(self):
        item = self.evidence("cap.pcap", pcap_bytes(scan_packets()))
        self.client.force_login(self.investigator)
        both = self.client.post(reverse("network_analysis:home"), {"evidence": item.pk, "file": SimpleUploadedFile("a.xml", NMAP), "confirm": "on"})
        neither = self.client.post(reverse("network_analysis:home"), {"confirm": "on"})
        for resp in (both, neither):
            self.assertContains(resp, "either a file to upload or an item from the vault")
        self.assertEqual(NetworkImport.objects.count(), 0)


class AccessAndExportTests(NetworkTestCase):
    def setUp(self):
        super().setUp()
        self.nmap = self.import_nmap()
        self.pcap = self.import_pcap()

    def test_reviewer_can_browse_but_not_import(self):
        self.client.force_login(self.reviewer)
        self.assertEqual(self.client.get(reverse("network_analysis:home")).status_code, 200)
        self.assertEqual(self.client.get(reverse("network_analysis:rules")).status_code, 200)
        self.assertEqual(self.post_import("scan.xml", NMAP).status_code, 403)
        self.assertEqual(NetworkImport.objects.count(), 2)

    def test_anonymous_is_redirected_everywhere(self):
        host = self.nmap.hosts.first()
        urls = [reverse("network_analysis:home"), reverse("network_analysis:rules"), reverse("network_analysis:host_detail", args=[host.pk])]
        for imp in (self.nmap, self.pcap):
            urls += [reverse(f"network_analysis:{n}", args=[imp.pk]) for n in ("import_detail", "export_json", "export_csv", "export_html")]
        for url in urls:
            self.assertEqual(Client().get(url).status_code, 302, url)
        self.assertEqual(Client().post(reverse("network_analysis:home"), {"file": SimpleUploadedFile("a.xml", NMAP)}).status_code, 302)

    def test_import_requires_csrf_token_and_confirmation(self):
        strict = Client(enforce_csrf_checks=True)
        strict.force_login(self.investigator)
        self.assertEqual(strict.post(reverse("network_analysis:home"), {"file": SimpleUploadedFile("a.xml", NMAP), "confirm": "on"}).status_code, 403)
        resp = self.post_import("a.xml", NMAP, user=self.investigator, confirm=False)
        self.assertContains(resp, "Confirm that you are authorized")

    def test_rules_page_lists_every_rule(self):
        self.client.force_login(self.reviewer)
        page = self.client.get(reverse("network_analysis:rules"))
        for rule_id in ("svc.telnet", "svc.docker_api", "script.ftp_anon", "pcap.scan.syn", "net.attack_surface"):
            self.assertContains(page, rule_id)

    def test_json_export(self):
        self.client.force_login(self.reviewer)
        resp = self.client.get(reverse("network_analysis:export_json", args=[self.nmap.pk]))
        self.assertIn("attachment", resp["Content-Disposition"])
        self.assertEqual(resp["Cache-Control"], "no-store")
        data = json.loads(resp.content)
        self.assertEqual((data["import"]["kind"], len(data["hosts"])), ("Nmap XML", 3))
        self.assertTrue(any(f["rule"] == "svc.telnet" for f in data["findings"]))
        self.assertIn("vulnerability databases", data["note"])
        pc = json.loads(self.client.get(reverse("network_analysis:export_json", args=[self.pcap.pk])).content)
        self.assertEqual((pc["capture"]["packets"], len(pc["conversations"])), (34, 32))

    def test_csv_exports(self):
        self.client.force_login(self.reviewer)
        rows = list(csv.DictReader(io.StringIO(self.client.get(reverse("network_analysis:export_csv", args=[self.nmap.pk])).content.decode())))
        self.assertTrue(any(r["address"] == "192.0.2.10" and r["port"] == "23" and r["service"] == "telnet" for r in rows))
        self.assertTrue(any(r["address"] == "192.0.2.30" and r["port"] == "" for r in rows))  # a host with no ports still appears
        conv = list(csv.DictReader(io.StringIO(self.client.get(reverse("network_analysis:export_csv", args=[self.pcap.pk])).content.decode())))
        self.assertEqual(len(conv), 32)

    def test_csv_neutralises_spreadsheet_formulas(self):
        xml = NMAP.replace(b"web01.example.test", b"=HYPERLINK(1)")
        imp = self.import_nmap(xml)
        body = self.client.get(reverse("network_analysis:export_csv", args=[imp.pk])).content.decode()
        self.assertIn("'=HYPERLINK(1)", body)

    def test_html_report_and_print_view(self):
        self.client.force_login(self.reviewer)
        html = self.client.get(reverse("network_analysis:export_html", args=[self.pcap.pk]))
        self.assertIn("attachment", html["Content-Disposition"])
        self.assertContains(html, "Possible SYN port scan")
        printable = self.client.get(reverse("network_analysis:export_html", args=[self.pcap.pk]), {"print": "1"})
        self.assertContains(printable, "data-print")
        self.assertNotIn("Content-Disposition", printable)

    def test_exports_are_audited(self):
        self.client.force_login(self.reviewer)
        self.client.get(reverse("network_analysis:export_json", args=[self.nmap.pk]))
        self.client.get(reverse("network_analysis:export_csv", args=[self.nmap.pk]))
        self.assertEqual(AuditEvent.objects.filter(action=AuditAction.NETWORK_EXPORTED).count(), 2)

    def test_home_search_and_filter(self):
        self.client.force_login(self.reviewer)
        url = reverse("network_analysis:home")
        kinds = lambda **q: {i.kind for i in self.client.get(url, q).context["imports"]}  # noqa: E731
        self.assertEqual(kinds(), {"nmap", "pcap"})
        self.assertEqual(kinds(kind="pcap"), {"pcap"})
        self.assertEqual(kinds(q="scan.xml"), {"nmap"})
        self.assertEqual(kinds(q=self.nmap.sha256[:10]), {"nmap"})

    def test_dashboard_shows_real_network_numbers(self):
        self.client.force_login(self.investigator)
        ctx = self.client.get(reverse("core:dashboard")).context
        self.assertEqual((ctx["network_imports"], ctx["network_hosts"]), (2, 2))
        self.assertGreaterEqual(ctx["network_risky"], 4)

    def test_dashboard_empty_state(self):
        NetworkImport.objects.all().delete()
        self.client.force_login(self.investigator)
        self.assertContains(self.client.get(reverse("core:dashboard")), "No network data yet")
