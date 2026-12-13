"""Transparent risk rules for network data (standard library only).

Every flag comes from a rule listed here, with its reason and advice. There is no hidden
scoring and NO vulnerability database or CVE matching: a rule says "this kind of service is
risky when exposed", not "this exact version is vulnerable". Rules are shown to users on the
"Rules" page, so they can see exactly why something was flagged.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

INFO, LOW, MEDIUM, HIGH, CRITICAL = 0, 1, 2, 3, 4
SEVERITY_NAMES = {0: "Informational", 1: "Low", 2: "Medium", 3: "High", 4: "Critical"}

# Thresholds used by rules below (shown on the Rules page).
MANY_OPEN_PORTS = 20
SYN_SCAN_TARGETS = 25
PING_SWEEP_TARGETS = 20
ARP_SCAN_REQUESTS = 50


@dataclass(frozen=True)
class ServiceRule:
    id: str
    title: str
    severity: int
    tcp: tuple[int, ...] = ()
    udp: tuple[int, ...] = ()
    names: tuple[str, ...] = ()  # Nmap service names (matched whole)
    rationale: str = ""
    recommendation: str = ""
    cleartext: bool = False  # also used to flag observed traffic in packet captures

    def matches(self, protocol: str, port: int, service: str) -> bool:
        if protocol == "tcp" and port in self.tcp:
            return True
        if protocol == "udp" and port in self.udp:
            return True
        service = (service or "").lower()
        return bool(service) and any(re.fullmatch(n, service) for n in self.names)


SERVICE_RULES: list[ServiceRule] = [
    ServiceRule("svc.docker_api", "Docker remote API exposed", CRITICAL, tcp=(2375,), names=("docker",),
                rationale="The unencrypted Docker API usually has no authentication; whoever can reach it can start privileged containers and take over the host.",
                recommendation="Never expose port 2375. Use the local socket, or TLS with client certificates on 2376, restricted by firewall."),
    ServiceRule("svc.telnet", "Telnet (cleartext remote login)", HIGH, tcp=(23,), names=("telnet",), cleartext=True,
                rationale="Telnet sends passwords and commands in cleartext and is a favourite target of botnets.",
                recommendation="Disable Telnet and use SSH. If a device only offers Telnet, isolate it from untrusted networks."),
    ServiceRule("svc.r_services", "Berkeley r-services (rsh, rlogin, rexec)", HIGH, tcp=(512, 513, 514), names=("exec", "login", "shell"),
                rationale="The r-services use host-based trust and cleartext, and are trivially abused.",
                recommendation="Disable them and use SSH with keys."),
    ServiceRule("svc.vnc", "VNC remote desktop", HIGH, tcp=(5900, 5901, 5902, 5903), names=("vnc", "vnc-http"),
                rationale="VNC often has weak or no authentication and weak encryption, and gives full desktop control.",
                recommendation="Do not expose VNC. Tunnel it through SSH or a VPN and require strong authentication."),
    ServiceRule("svc.ipmi", "IPMI / BMC management interface", HIGH, udp=(623,), names=("asf-rmcp", "ipmi"),
                rationale="IPMI 2.0 has well-known authentication weaknesses (hash disclosure) and controls the hardware.",
                recommendation="Keep BMC interfaces on a dedicated management network, disable IPMI-over-LAN if unused, use strong passwords."),
    ServiceRule("svc.redis", "Redis exposed", HIGH, tcp=(6379,), names=("redis",),
                rationale="Redis is frequently deployed without authentication and can be abused to write files or run code.",
                recommendation="Bind to localhost or an internal interface, require authentication and use firewall rules."),
    ServiceRule("svc.mongodb", "MongoDB exposed", HIGH, tcp=(27017, 27018), names=("mongod", "mongodb"),
                rationale="MongoDB instances are often left without authentication and have been mass-compromised.",
                recommendation="Enable authentication, bind to internal interfaces and firewall the port."),
    ServiceRule("svc.memcached", "Memcached exposed", HIGH, tcp=(11211,), udp=(11211,), names=("memcache", "memcached"),
                rationale="Memcached has no authentication by default and its UDP interface is used for traffic amplification attacks.",
                recommendation="Bind to localhost, disable UDP and firewall the port."),
    ServiceRule("svc.elasticsearch", "Elasticsearch exposed", HIGH, tcp=(9200, 9300), names=("wap-wsp",),
                rationale="Elasticsearch often runs without authentication and holds sensitive data.",
                recommendation="Enable security features, bind to internal interfaces and firewall the ports."),
    ServiceRule("svc.smb", "SMB / Windows file sharing", MEDIUM, tcp=(139, 445), names=("microsoft-ds", "netbios-ssn", "smb"),
                rationale="SMB exposure enables share enumeration, credential relay and has a long history of wormable vulnerabilities.",
                recommendation="Do not expose SMB beyond the local network, disable SMBv1, and require signing."),
    ServiceRule("svc.msrpc", "Microsoft RPC endpoint mapper", MEDIUM, tcp=(135,), names=("msrpc",),
                rationale="Lets remote parties enumerate Windows services and has been used for lateral movement.",
                recommendation="Block at the network edge."),
    ServiceRule("svc.rdp", "Remote Desktop (RDP)", MEDIUM, tcp=(3389,), names=("ms-wbt-server", "rdp"),
                rationale="Internet-exposed RDP is a leading ransomware entry point and is brute-forced constantly.",
                recommendation="Place RDP behind a VPN or gateway, enable network-level authentication and multi-factor authentication."),
    ServiceRule("svc.winrm", "Windows Remote Management", MEDIUM, tcp=(5985, 5986), names=("wsman", "winrm"),
                rationale="WinRM allows remote command execution if credentials are obtained.",
                recommendation="Restrict to management hosts; prefer HTTPS (5986)."),
    ServiceRule("svc.ftp", "FTP (cleartext file transfer)", MEDIUM, tcp=(21,), names=("ftp",), cleartext=True,
                rationale="FTP sends credentials and data in cleartext.",
                recommendation="Replace with SFTP or FTPS and disable anonymous access."),
    ServiceRule("svc.tftp", "TFTP (no authentication)", MEDIUM, udp=(69,), names=("tftp",), cleartext=True,
                rationale="TFTP has no authentication or encryption and often exposes device configuration files.",
                recommendation="Disable TFTP, or restrict it to a provisioning VLAN."),
    ServiceRule("svc.snmp", "SNMP", MEDIUM, udp=(161, 162), names=("snmp", "snmptrap"), cleartext=True,
                rationale="SNMP v1/v2c send community strings in cleartext, and default communities such as 'public' leak device data.",
                recommendation="Use SNMPv3 with authentication and encryption, change default communities, restrict by source address."),
    ServiceRule("svc.pop3", "POP3 (cleartext mail retrieval)", MEDIUM, tcp=(110,), names=("pop3",), cleartext=True,
                rationale="Plain POP3 sends mailbox passwords in cleartext.",
                recommendation="Use POP3S (995) or STARTTLS and disable plaintext logins."),
    ServiceRule("svc.imap", "IMAP (cleartext mail access)", MEDIUM, tcp=(143,), names=("imap",), cleartext=True,
                rationale="Plain IMAP sends mailbox passwords in cleartext.",
                recommendation="Use IMAPS (993) or STARTTLS and disable plaintext logins."),
    ServiceRule("svc.nfs", "NFS / RPC portmapper", MEDIUM, tcp=(111, 2049), udp=(111, 2049), names=("nfs", "rpcbind", "sunrpc"),
                rationale="Exported NFS shares may be mountable by unauthorised hosts and portmapper aids enumeration.",
                recommendation="Restrict exports by host, use NFSv4 with Kerberos, and firewall the ports."),
    ServiceRule("svc.x11", "X11 display server", MEDIUM, tcp=(6000, 6001, 6002), names=("x11",),
                rationale="An open X server allows screen capture and keystroke injection.",
                recommendation="Disable TCP listening for X11 and use SSH forwarding."),
    ServiceRule("svc.mysql", "MySQL / MariaDB exposed", MEDIUM, tcp=(3306,), names=("mysql",),
                rationale="Database ports exposed to untrusted networks invite credential guessing and exploitation.",
                recommendation="Bind to internal interfaces or localhost and firewall the port."),
    ServiceRule("svc.postgres", "PostgreSQL exposed", MEDIUM, tcp=(5432,), names=("postgresql",),
                rationale="Database ports exposed to untrusted networks invite credential guessing and exploitation.",
                recommendation="Restrict with pg_hba.conf and firewall; use TLS."),
    ServiceRule("svc.mssql", "Microsoft SQL Server exposed", MEDIUM, tcp=(1433,), udp=(1434,), names=("ms-sql-s", "ms-sql-m"),
                rationale="Database ports exposed to untrusted networks invite credential guessing and exploitation.",
                recommendation="Restrict access to application servers and firewall the port."),
    ServiceRule("svc.oracle", "Oracle database listener exposed", MEDIUM, tcp=(1521,), names=("oracle", "oracle-tns"),
                rationale="Database listeners exposed to untrusted networks invite enumeration and exploitation.",
                recommendation="Restrict access to application servers and firewall the port."),
    ServiceRule("svc.kubelet", "Kubernetes kubelet API", MEDIUM, tcp=(10250,), names=("kubelet",),
                rationale="An exposed kubelet API with weak authentication allows command execution in containers.",
                recommendation="Require authentication and authorization, and firewall the port."),
    ServiceRule("svc.ldap", "LDAP (cleartext directory access)", LOW, tcp=(389,), udp=(389,), names=("ldap",), cleartext=True,
                rationale="Plain LDAP binds send credentials in cleartext and expose directory data.",
                recommendation="Use LDAPS (636) or StartTLS and require signing."),
    ServiceRule("svc.http", "HTTP without TLS", LOW, tcp=(80, 8000, 8008, 8080, 8888), names=("http", "http-alt", "http-proxy"), cleartext=True,
                rationale="Unencrypted web traffic can be read or modified in transit.",
                recommendation="Serve over HTTPS and redirect HTTP to HTTPS."),
    ServiceRule("svc.smtp", "SMTP (mail transfer)", INFO, tcp=(25, 587), names=("smtp", "submission"), cleartext=True,
                rationale="Mail transfer is exposed. Check it is not an open relay and that STARTTLS is offered.",
                recommendation="Require authentication for relaying and enable STARTTLS."),
    ServiceRule("svc.ssh", "SSH remote administration", INFO, tcp=(22,), names=("ssh",),
                rationale="Remote administration is reachable from this vantage point.",
                recommendation="Restrict by source address, use key-based authentication and disable root login."),
]


@dataclass(frozen=True)
class ScriptRule:
    id: str
    title: str
    severity: int
    script_id: str
    contains: str
    rationale: str
    recommendation: str


SCRIPT_RULES: list[ScriptRule] = [
    ScriptRule("script.ftp_anon", "Anonymous FTP login allowed", HIGH, "ftp-anon", "Anonymous FTP login allowed",
               "The Nmap ftp-anon script reports that anyone can log in without credentials.",
               "Disable anonymous FTP unless it is intentionally public, and ensure no sensitive data is reachable."),
    ScriptRule("script.smb_signing", "SMB signing not required", MEDIUM, "smb2-security-mode", "not required",
               "Without required signing, SMB sessions can be relayed or tampered with.",
               "Require SMB signing via group policy or Samba configuration."),
    ScriptRule("script.http_default", "Default web server page", LOW, "http-title", "Welcome to nginx",
               "A default page suggests an unconfigured or forgotten web server.",
               "Remove or properly configure unused web servers."),
]

GENERIC_RULES = {
    "net.attack_surface": {
        "title": "Large number of open ports", "severity": LOW,
        "rationale": f"A host with {MANY_OPEN_PORTS} or more open ports has a large attack surface.",
        "recommendation": "Close or firewall services that are not needed.",
    },
    "pcap.scan.syn": {
        "title": "Possible SYN port scan", "severity": MEDIUM,
        "rationale": f"One source sent TCP SYN packets (without ACK) to {SYN_SCAN_TARGETS} or more distinct destination address/port pairs.",
        "recommendation": "Confirm whether the source is an authorised scanner. If not, investigate and block it.",
    },
    "pcap.scan.ping": {
        "title": "Possible ping sweep", "severity": LOW,
        "rationale": f"One source sent ICMP echo requests to {PING_SWEEP_TARGETS} or more distinct hosts.",
        "recommendation": "Confirm whether the source is an authorised scanner or monitoring system.",
    },
    "pcap.scan.arp": {
        "title": "Possible ARP scan", "severity": LOW,
        "rationale": f"One source sent {ARP_SCAN_REQUESTS} or more ARP requests.",
        "recommendation": "Confirm whether the source is an authorised scanner. Frequent ARP requests can also indicate ARP spoofing tools.",
    },
}


def rule_catalog() -> list[dict]:
    """Flat, human-readable list of every rule (shown on the Rules page)."""
    rows = []
    for r in SERVICE_RULES:
        match = ", ".join([f"{p}/tcp" for p in r.tcp] + [f"{p}/udp" for p in r.udp])
        if r.names:
            match += (" or " if match else "") + "Nmap service name: " + ", ".join(r.names)
        rows.append({"id": r.id, "title": r.title, "severity": SEVERITY_NAMES[r.severity],
                     "applies_to": "Nmap open ports" + (" and packet captures" if r.cleartext else ""),
                     "match": match, "rationale": r.rationale, "recommendation": r.recommendation})
    for s in SCRIPT_RULES:
        rows.append({"id": s.id, "title": s.title, "severity": SEVERITY_NAMES[s.severity], "applies_to": "Nmap script output",
                     "match": f"script '{s.script_id}' output contains '{s.contains}'", "rationale": s.rationale, "recommendation": s.recommendation})
    for rid, g in GENERIC_RULES.items():
        rows.append({"id": rid, "title": g["title"], "severity": SEVERITY_NAMES[g["severity"]],
                     "applies_to": "Packet captures" if rid.startswith("pcap.") else "Nmap hosts",
                     "match": "threshold rule (see rationale)", "rationale": g["rationale"], "recommendation": g["recommendation"]})
    return rows


@dataclass
class NetFinding:
    rule_id: str
    title: str
    severity: int
    subject: str
    evidence: str
    rationale: str
    recommendation: str
    host: str = ""


def match_service_rule(protocol: str, port: int, service: str) -> ServiceRule | None:
    for rule in SERVICE_RULES:
        if rule.matches(protocol, port, service):
            return rule
    return None


def nmap_findings(hosts) -> list[NetFinding]:
    """Apply the rules to parsed Nmap hosts (objects from nmapxml.parse_nmap_xml)."""
    findings: list[NetFinding] = []
    for host in hosts:
        if host.state != "up":
            continue
        open_ports = [p for p in host.ports if p.state == "open"]
        for p in open_ports:
            subject = f"{host.address}:{p.port}/{p.protocol}"
            banner = " ".join(x for x in (p.service, p.product, p.version) if x).strip() or "unidentified service"
            rule = match_service_rule(p.protocol, p.port, p.service)
            if rule:
                findings.append(NetFinding(rule.id, rule.title, rule.severity, subject,
                                           f"Port {p.port}/{p.protocol} is open. Nmap reports: {banner}.",
                                           rule.rationale, rule.recommendation, host.address))
            for script in p.scripts:
                for sr in SCRIPT_RULES:
                    if script.id == sr.script_id and sr.contains.lower() in script.output.lower():
                        findings.append(NetFinding(sr.id, sr.title, sr.severity, subject,
                                                   f"Script {script.id} output: {script.output[:200]}",
                                                   sr.rationale, sr.recommendation, host.address))
        if len(open_ports) >= MANY_OPEN_PORTS:
            g = GENERIC_RULES["net.attack_surface"]
            findings.append(NetFinding("net.attack_surface", g["title"], g["severity"], host.address,
                                       f"{len(open_ports)} open ports were reported.", g["rationale"], g["recommendation"], host.address))
    findings.sort(key=lambda f: (-f.severity, f.rule_id, f.subject))
    return findings
