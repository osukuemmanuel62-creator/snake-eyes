"""Safe Nmap XML importer (standard library only).

Imported files are untrusted. Protections:

* size limit, and the whole file must be well-formed XML with an ``<nmaprun>`` root;
* DOCTYPE with an internal subset or external identifier, and any ENTITY declaration, are
  rejected before parsing (blocks XXE and "billion laughs" entity-expansion attacks), while
  the plain ``<!DOCTYPE nmaprun>`` that Nmap itself writes is accepted;
* only UTF-8 / ASCII / Latin-1 files are accepted (stops encoding tricks around the checks);
* element depth, host count, ports per host and total ports are capped; if a cap is hit the
  import is marked truncated instead of consuming unbounded memory;
* every value is length-limited and stripped of control characters, addresses and ports are
  validated; nothing in the file is ever executed or fetched (no stylesheet, no network).
"""

from __future__ import annotations

import io
import ipaddress
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone


class NmapParseError(ValueError):
    """The file is not an acceptable Nmap XML file. The message is safe to show."""


@dataclass(frozen=True)
class NmapLimits:
    max_bytes: int = 50 * 1024 * 1024
    max_hosts: int = 5000
    max_ports_per_host: int = 5000
    max_ports_total: int = 100000
    max_depth: int = 20
    max_scripts_per_port: int = 20


@dataclass
class ScriptData:
    id: str
    output: str


@dataclass
class PortData:
    port: int
    protocol: str
    state: str
    reason: str = ""
    service: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    tunnel: str = ""
    cpe: list[str] = field(default_factory=list)
    scripts: list[ScriptData] = field(default_factory=list)


@dataclass
class HostData:
    address: str
    addr_type: str
    state: str
    hostname: str = ""
    mac: str = ""
    vendor: str = ""
    os_name: str = ""
    os_accuracy: int | None = None
    ports: list[PortData] = field(default_factory=list)


@dataclass
class NmapRun:
    scanner: str = ""
    version: str = ""
    args: str = ""
    start: datetime | None = None
    end: datetime | None = None
    elapsed: float | None = None
    hosts_up: int | None = None
    hosts_down: int | None = None
    hosts_total: int | None = None
    hosts: list[HostData] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    truncated: bool = False


_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_ENCODING = re.compile(rb"<\?xml[^>]*?encoding\s*=\s*[\"']([^\"']+)[\"']", re.I)
_ALLOWED_ENCODINGS = {"utf-8", "utf8", "us-ascii", "ascii", "iso-8859-1", "latin-1", "latin1"}
_PROTOCOLS = {"tcp", "udp", "sctp", "ip"}


def _clean(value, limit: int = 200) -> str:
    return _CONTROL.sub("", str(value or ""))[:limit].strip()


def _epoch(value) -> datetime | None:
    try:
        return datetime.fromtimestamp(int(value), tz=timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def check_xml_safety(data: bytes) -> None:
    """Reject encodings and DTD constructs that enable XML attacks."""
    head = data[:4]
    if head.startswith((b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff", b"\xff\xfe\x00\x00")) or b"\x00" in data[:64]:
        raise NmapParseError("Only UTF-8 or ASCII XML files are accepted.")
    match = _ENCODING.search(data[:200])
    if match and match.group(1).decode("ascii", "ignore").lower() not in _ALLOWED_ENCODINGS:
        raise NmapParseError("Unsupported XML encoding. Only UTF-8, ASCII and Latin-1 are accepted.")
    if b"<!ENTITY" in data or b"<!ATTLIST" in data or b"<!ELEMENT" in data:
        raise NmapParseError("The file declares XML entities or DTD content, which is not allowed.")
    start = data.find(b"<!DOCTYPE")
    if start != -1:
        end = data.find(b">", start)
        declaration = data[start : end if end != -1 else start + 200]
        if b"[" in declaration or b"SYSTEM" in declaration or b"PUBLIC" in declaration:
            raise NmapParseError("The file has a DOCTYPE with external or internal definitions, which is not allowed.")


def parse_nmap_xml(path, limits: NmapLimits | None = None) -> NmapRun:
    limits = limits or NmapLimits()
    try:
        with open(path, "rb") as handle:
            data = handle.read(limits.max_bytes + 1)
    except OSError:
        raise NmapParseError("The file could not be read.") from None
    if len(data) > limits.max_bytes:
        raise NmapParseError(f"The file is larger than the {limits.max_bytes // (1024 * 1024)} MB limit.")
    if not data.strip():
        raise NmapParseError("The file is empty.")
    check_xml_safety(data)

    run = NmapRun()
    depth = 0
    total_ports = 0
    root_seen = False
    try:
        for event, elem in ET.iterparse(io.BytesIO(data), events=("start", "end")):
            if event == "start":
                depth += 1
                if depth > limits.max_depth:
                    raise NmapParseError("The XML is nested too deeply.")
                if depth == 1:
                    if elem.tag != "nmaprun":
                        raise NmapParseError("This is not an Nmap XML file (the root element is not <nmaprun>).")
                    root_seen = True
                    run.scanner = _clean(elem.get("scanner"), 40)
                    run.version = _clean(elem.get("version"), 40)
                    run.args = _clean(elem.get("args"), 1000)
                    run.start = _epoch(elem.get("start"))
                continue

            depth -= 1
            if elem.tag == "host" and depth == 1:
                if len(run.hosts) >= limits.max_hosts:
                    run.truncated = True
                    run.warnings.append(f"Only the first {limits.max_hosts} hosts were imported.")
                    break
                host = _read_host(elem, limits, run)
                if host is not None:
                    total_ports += len(host.ports)
                    run.hosts.append(host)
                elem.clear()
                if total_ports >= limits.max_ports_total:
                    run.truncated = True
                    run.warnings.append(f"The port limit of {limits.max_ports_total} was reached; the rest was ignored.")
                    break
            elif elem.tag == "finished" and depth == 2:
                run.end = _epoch(elem.get("time")) or run.end
                try:
                    run.elapsed = float(elem.get("elapsed"))
                except (TypeError, ValueError):
                    pass
            elif elem.tag == "hosts" and depth == 2:
                for key, attr in (("up", "hosts_up"), ("down", "hosts_down"), ("total", "hosts_total")):
                    try:
                        setattr(run, attr, int(elem.get(key)))
                    except (TypeError, ValueError):
                        pass
    except ET.ParseError:
        raise NmapParseError("The file is not well-formed XML.") from None
    if not root_seen:
        raise NmapParseError("This is not an Nmap XML file.")
    return run


def _read_host(elem, limits: NmapLimits, run: NmapRun) -> HostData | None:
    status = elem.find("status")
    state = _clean(status.get("state") if status is not None else "unknown", 20) or "unknown"

    ipv4 = ipv6 = mac = vendor = ""
    for addr in elem.findall("address"):
        kind, value = addr.get("addrtype", ""), _clean(addr.get("addr"), 64)
        try:
            if kind == "ipv4" and not ipv4:
                ipv4 = str(ipaddress.IPv4Address(value))
            elif kind == "ipv6" and not ipv6:
                ipv6 = str(ipaddress.IPv6Address(value))
            elif kind == "mac" and not mac:
                mac, vendor = value[:32], _clean(addr.get("vendor"), 80)
        except ValueError:
            run.warnings.append("A host address in the file was not valid and was ignored.")
    address, addr_type = (ipv4, "ipv4") if ipv4 else (ipv6, "ipv6") if ipv6 else (mac, "mac")
    if not address:
        return None

    hostname = ""
    for name in elem.findall("hostnames/hostname"):
        hostname = _clean(name.get("name"), 255)
        if hostname:
            break

    os_name, os_accuracy = "", None
    match = elem.find("os/osmatch")
    if match is not None:
        os_name = _clean(match.get("name"), 120)
        try:
            os_accuracy = max(0, min(100, int(match.get("accuracy"))))
        except (TypeError, ValueError):
            pass

    ports: list[PortData] = []
    for port in elem.findall("ports/port"):
        if len(ports) >= limits.max_ports_per_host:
            run.warnings.append(f"Host {address}: only the first {limits.max_ports_per_host} ports were imported.")
            run.truncated = True
            break
        protocol = _clean(port.get("protocol"), 10).lower()
        try:
            number = int(port.get("portid"))
        except (TypeError, ValueError):
            continue
        if protocol not in _PROTOCOLS or not 0 <= number <= 65535:
            continue
        st = port.find("state")
        svc = port.find("service")
        item = PortData(
            port=number, protocol=protocol,
            state=_clean(st.get("state") if st is not None else "unknown", 30) or "unknown",
            reason=_clean(st.get("reason") if st is not None else "", 40),
        )
        if svc is not None:
            item.service = _clean(svc.get("name"), 60).lower()
            item.product = _clean(svc.get("product"), 100)
            item.version = _clean(svc.get("version"), 60)
            item.extrainfo = _clean(svc.get("extrainfo"), 120)
            item.tunnel = _clean(svc.get("tunnel"), 20)
            item.cpe = [_clean(c.text, 120) for c in svc.findall("cpe")][:5]
        for script in port.findall("script")[: limits.max_scripts_per_port]:
            item.scripts.append(ScriptData(_clean(script.get("id"), 80), _clean(script.get("output"), 1000)))
        ports.append(item)

    return HostData(address=address, addr_type=addr_type, state=state, hostname=hostname, mac=mac, vendor=vendor,
                    os_name=os_name, os_accuracy=os_accuracy, ports=ports)
