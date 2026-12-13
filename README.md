# Snake Eyes

**See Threats. Preserve Evidence. Strengthen Security.**

A Django platform for authorized vulnerability assessment, digital forensics, evidence management and security reporting, built for Kali Linux.

> **Status: Phase 4 of 6 (Network Analysis).** Phases 1 to 4 are working: login and roles, the vulnerability scanner, the evidence vault, and Nmap/PCAP analysis. Investigation cases and consolidated reporting are *not built yet*; the interface says so instead of faking them.

## What is included

| Area | What you get |
|---|---|
| Authentication / RBAC | Django login, 12-character passwords, lockout after repeated failures, roles `admin`, `investigator`, `reviewer` |
| Audit log | Append-only record of sign-ins, user changes, scans, rejected scans, target changes and report exports |
| **Authorized targets** | Admin-managed allowlist (exact host, `*.subdomain` wildcard, or exact IP) with a required written-authorization note. Nothing outside it can be scanned |
| **Vulnerability scanner** | HTTPS use, redirect safety, TLS certificate / expiry / negotiated version, six security headers (+ CSP quality), cookie `Secure` / `HttpOnly` / `SameSite`, version-disclosure headers |
| **SSRF protection** | Allowlist + DNS validation of *every* resolved address + connection pinned to the validated IP + same checks on every redirect hop. Loopback, private, link-local, reserved and cloud-metadata ranges blocked |
| **Findings** | Severity (Informational to Critical), explanation, impact, remediation, evidence from the scan and a `curl`/`openssl` command to reproduce it |
| **Scan history and comparison** | Every scan is stored; pick two to see new, resolved and changed findings |
| **Reports** | Download HTML or JSON; "Print / save as PDF" view (uses your browser, no extra dependency) |
| **Evidence vault** | Upload with streaming size limit; SHA-256 + legacy MD5 computed while writing and re-checked from disk; random server-side names; originals read-only, outside any web directory, never overwritten or deleted by the app |
| **File analysis** | On a temporary working copy: content-based type detection (not the extension), extension/content mismatch, entropy, format facts (image size, PDF keywords, ZIP/Office structure), and triage flags such as double extensions and Unicode right-to-left-override names |
| **Integrity** | Re-hash any item or all items on demand; tampering or a missing file is detected and recorded; the recorded hash is never overwritten |
| **Chain of custody** | Append-only, hash-chained log per item (upload, analysis, downloads, verifications, notes, edits). Editing or removing an entry breaks the chain and is flagged |
| **Notes and case references** | Permanent notes; case reference and description edits are logged with old and new values |
| **Exports** | Evidence inventory (CSV with spreadsheet-formula protection, JSON), integrity report (HTML, JSON, print to PDF), per-item report |
| **Nmap XML import** | Hosts, ports, protocols, services and reported versions; searchable and filterable (address, name, service, product, port, OS, state, minimum risk); host detail pages with per-port explanations |
| **PCAP / PCAPNG import** | Packet and byte counts, protocol mix, top talkers, DNS query names, time line, conversations (searchable by IP, port, protocol); micro/nanosecond pcap in either byte order, pcapng, Ethernet/VLAN/Linux-cooked/loopback/raw links |
| **Transparent risk rules** | 30+ published rules (cleartext remote access, exposed databases, SMB/RDP, anonymous FTP, scan-like behaviour ...) listed on a Rules page with reason and advice. No hidden scoring and no CVE matching |
| **Safe parsing** | XML entity/DTD content rejected (XXE and entity bombs), size/host/port/packet/time limits, bounded decoders, fuzz-tested; only headers, ports and DNS names are kept, never payloads or passwords |
| **Vault integration** | Analyse a preserved capture straight from the Evidence Vault (its hash is verified first and the use is recorded in the custody log) |
| **Exports** | Per-import JSON, CSV (formula-safe) and HTML report (print to PDF) |
| Dashboard | Real counts: assessments, findings by severity (latest scan per target), per-scan trend, recent scans, evidence integrity status, network imports and risky findings |

## What the scanner does *not* test

Application flaws (SQL injection, XSS, auth bugs), legacy TLS versions/ciphers a server might still accept, certificate revocation, anything behind a login, and CVE matching of version strings. This list is shown on the scanner page and in every report.

## Requirements

* Kali Linux, **Python 3.12 or newer** (`python3 --version`), `python3-venv`
* Phases 2 to 4 need **no new Python packages**. The scanner, forensic tools and network parsers use only the standard library (`openssl` is only needed for the optional TLS lab test)

## Setup / upgrading from Phase 1 (run from the folder containing `manage.py`)

```bash
python3 -m venv .venv            # skip if you already have .venv
source .venv/bin/activate
pip install -r requirements.txt

# Phases 2 to 4 add the scanner, forensics and network tables and new audit event types.
# makemigrations WRITES migration files; migrate APPLIES them to the database.
python manage.py makemigrations scanner forensics network_analysis audit
python manage.py migrate

python manage.py createsuperuser # only on a fresh database
python manage.py test            # Django-aware tests (about 370)
python manage.py runserver       # open http://127.0.0.1:8000/
```

`.env` and `DJANGO_SECRET_KEY` are created automatically on the first `manage.py` command.

## Safe local scanner testing (step by step)

Practise on your own machine, never on someone else's system.

1. **Enable lab mode** by adding this line to `.env`, then restart `runserver`:
   `SCANNER_LAB_MODE=True`
2. **Start the lab target** in a second terminal (it listens on 127.0.0.1 only):
   `python scripts/lab_server.py`
3. Sign in as an **administrator**, open **Vulnerability Scanner > Authorized targets > Add target** and enter:
   pattern `127.0.0.1`, any description, an authorization note such as "my own lab", extra port `8001`, and tick **Local lab target**.
4. Open **Vulnerability Scanner**, enter `http://127.0.0.1:8001/`, tick the confirmation box and run the scan. You should see about 11 findings (missing headers, insecure cookie, version disclosure, plain HTTP).
5. Stop the lab server (Ctrl+C), start the fixed version `python scripts/lab_server.py --hardened`, scan again, then use **Scan History > Compare** to see the resolved findings.
6. **Try the protections:** scan `http://127.0.0.1:8001/` with lab mode off, or a host that is not on the list, or `http://169.254.169.254/`. Each is refused and recorded in **Audit Logs**.

Cloud-metadata and link-local addresses are blocked even in lab mode.

## Network analysis: import examples

Active scanning is **not** part of Snake Eyes. You run Nmap or a capture tool yourself, only against networks you are authorized to test, and import the results.

```bash
# Nmap against YOUR OWN lab range (write XML output with -oX)
nmap -sV -oX lab_scan.xml 192.168.56.0/24

# Packet capture on your lab interface (stop with Ctrl+C)
sudo tcpdump -i eth1 -w lab.pcap

# Or try the importers first with fabricated sample data (documentation address ranges)
python scripts/make_samples.py     # writes samples/sample_nmap.xml and samples/sample.pcap
```

1. Open **Network Analysis**, choose the file (or pick a preserved item from the Evidence Vault), tick the authorization box and press **Analyse**.
2. Nmap results: filter hosts (for example `telnet`, `3389`, `nginx`, risk at least *Medium*) and open a host to see each port with the rule that flagged it. PCAP results: read the protocol mix, the time line and DNS names, and search conversations.
3. Open **Risk rules** to see exactly what is flagged and why. Remember that a rule marks a *kind* of exposure; it does not prove a vulnerability, and no flags does not prove safety.
4. Export JSON/CSV/HTML from the import page. For evidence-grade work, add the capture to the **Evidence Vault** first so it is hashed and preserved, then analyse it from there. The imported file itself is deleted after parsing; only results are kept.

**Why a built-in PCAP parser instead of Scapy or PyShark:** a full dissector is a large attack surface for untrusted files and hard to bound, and neither library could be installed or tested in the build environment. The bundled parser reads only headers, ports and DNS query names, caps every length it reads, is fuzz-tested, and has no dependencies. It does not decode application protocols or reassemble streams. If you later need deep dissection, add Scapy as an optional, separate tool and keep this module as the safe default.

**What the rules do not do:** no CVE or version matching, no packet-payload inspection, no TLS decryption, no stream reassembly. TCP "cleartext traffic" findings require an acknowledged (established) conversation, so unanswered SYN probes are reported as scan-like behaviour instead.

## Evidence handling: upload and hash-verification examples

1. Sign in as an **investigator** or **administrator**, open **Digital Forensics**, choose a file, add a description, case reference and acquisition note, tick the authorization box and press **Hash and preserve**.
2. You land on the item page (for example `EV-2026-000001`) showing the SHA-256, the detected type, any triage indicators and the custody log.
3. Check the hash yourself from a terminal, on your original file:

   ```bash
   sha256sum suspect.img                      # compare with the SHA-256 shown in Snake Eyes
   python scripts/verify_file.py suspect.img <sha256-from-the-report>   # prints MATCH or MISMATCH
   ```
4. **Verify integrity now** (item page) or **Verify all hashes now** (vault) re-reads the stored files and compares them with the recorded hashes. To see detection work on a throwaway item, change its stored file under `evidence_store/originals/` and verify again: the item turns *FAILED* and the failure is logged. (Only ever do this with test data, never real evidence.)
5. **Download original** is a POST button so it cannot be triggered by link prefetching; each download is logged. Reviewers can see metadata and hashes but cannot download.
6. In the vault use **Inventory CSV / JSON** and **Integrity report** to export, with the current filters applied. The integrity report also has a print view (Print / save as PDF).

Reading the flags: they are indicators to review, not malware verdicts. A flag-free file is not proven safe. File timestamps can be altered by copying or uploading, so only the hash and custody log are authoritative.

**Where files live:** `evidence_store/` (override with `EVIDENCE_ROOT`) with `originals/`, `incoming/` and `work/`. It is created with private permissions, is git-ignored, and is not reachable through any URL.

**Limits and behaviour:** uploads over `EVIDENCE_MAX_UPLOAD_BYTES` (100 MB by default) are stopped while arriving. Uploaded files are never executed, imported or extracted (ZIPs are only listed by entry name). There is no delete function by design.

## Tests: unit, integration and manual

| Type | Where | Run |
|---|---|---|
| Unit (no Django, no network): URL validation, SSRF guard, checks, engine with a mocked fetcher; evidence storage, hashing, file types, metadata, custody hash chain; Nmap XML and PCAP parsers (including hostile and fuzzed input), risk rules | `scanner/tests/test_urlnorm.py`, `test_netguard.py`, `test_engine.py`, `forensics/tests/test_core.py`, `network_analysis/tests/test_core.py` | `python manage.py test scanner forensics network_analysis` (or `python -m unittest network_analysis.tests.test_core`) |
| Integration (Django views/DB; network mocked; evidence stored in a temporary directory) | `scanner/tests/test_views.py`, `forensics/tests/test_views.py`, `network_analysis/tests/test_views.py`, `core/`, `accounts/`, `audit/` tests | `python manage.py test` |
| **Lab** integration (real HTTP client against throwaway servers on 127.0.0.1: plain, self-signed TLS, malformed, silent, oversized) | `scanner/tests/test_lab_server.py` | `SNAKEEYES_LAB_TESTS=1 python manage.py test scanner.tests.test_lab_server` |
| Manual | The lab walk-through, the evidence examples and the network import examples | browser |

No automated test contacts a public website.

## Project layout

```
snakeeyes_project/
├── manage.py   requirements.txt   .env.example
├── scripts/            make_env.py, lab_server.py, verify_file.py, make_samples.py
├── samples/            synthetic sample_nmap.xml and sample.pcap (generated)
├── snakeeyes/          settings.py, urls.py
├── core/               dashboard, navigation, settings page, module catalog
├── accounts/           custom User + roles, login, throttling, user management
├── audit/              append-only audit log
├── scanner/
│   ├── urlnorm.py      URL validation and normalisation
│   ├── netguard.py     allowlist matching + SSRF/IP rules
│   ├── http_client.py  pinned-IP HTTP(S) client with size and time limits
│   ├── checks.py       every check: explanation, impact, remediation, reproduction
│   ├── engine.py       scan orchestration, redirect handling (no Django)
│   ├── models.py  services.py  views.py  forms.py  compare.py  reports.py
│   └── tests/
├── forensics/
│   ├── storage.py      private evidence store: streaming write, hashing, working copies
│   ├── filetype.py     content-based file type detection (magic bytes)
│   ├── metadata.py     metadata, mismatch detection, triage flags, filename sanitising
│   ├── hashchain.py    tamper-evident custody chain
│   ├── models.py  services.py  views.py  forms.py  exports.py  upload.py
│   └── tests/
├── network_analysis/
│   ├── rules.py        every risk rule, with reason and advice
│   ├── nmapxml.py      safe Nmap XML parser
│   ├── pcapparse.py    bounded PCAP/PCAPNG reader and packet decoder
│   ├── pcapanalysis.py summary, conversations, scan detection
│   ├── samplegen.py    synthetic packet/file builders (tests and samples)
│   ├── models.py  services.py  views.py  forms.py  exports.py
│   └── tests/
└── static/             CSS design system, JS
```

## Scanner limits (all configurable in `.env`)

10 s per request, 30 s per scan, 5 redirects, 256 KiB read per response (the body is discarded), 20 scan attempts per user per hour, 3 scans at once. Scans run inside the web request because they are tightly bounded; no task queue is needed yet.

## Roles

| Role | Scanner | Targets | Evidence | Network analysis | Audit logs | Users / Settings |
|---|---|---|---|---|---|---|
| Administrator | run, view, export | add / edit | upload, download, verify, annotate, export | import, view, export | view | manage |
| Investigator | run, view, export | view | upload, download, verify, annotate, export | import, view, export | view | no |
| Read-only reviewer | view, export | view | view records and hashes, export; no file access | view, export | no | no |

## Known limitations (addressed in Phase 6)

* The lockout and the "scans at once" limit are approximate under heavy parallel load (in-process cache / database count); use a shared cache and a task queue for multi-worker production.
* Audit immutability is enforced in code, not by database triggers. No Content-Security-Policy header or production web server setup yet.
* Reports are HTML/JSON/CSV; true server-side PDF (e.g. reportlab) comes with Phase 5. Use "Print / save as PDF" meanwhile.
* The custody chain detects tampering but cannot stop someone with direct database access from rewriting it entirely. Back up the database, restrict access, and keep exported integrity reports off-system.
* Production: put `EVIDENCE_ROOT` on an encrypted, backed-up volume; also cap request bodies in the web server (for example nginx `client_max_body_size`). There is no antivirus scanning of uploads (files are never executed, but handle real malware in an isolated lab). Read-only file permissions do not stop root.
* Network imports are parsed inside the request within hard limits (50 MB, 200,000 packets, 30 s). Larger captures should be filtered first (for example with `tcpdump -r big.pcap -w small.pcap 'host 10.0.0.5'`) or processed by a background job (Phase 6). Only parsed results are stored.
* Large files are hashed inside the request. Very large evidence (many GB) needs a background job (planned for Phase 6) and a higher web-server timeout.
* The scanner sees DNS answers at one moment. It pins the validated IP for the connection, which prevents DNS rebinding between check and use, but a hostile authorized-target owner is outside the threat model.
* The HTML/PDF report and UI use no external resources, so there is no Bootstrap yet (planned for Phase 6 if you want it).

## Troubleshooting

| Problem | Fix |
|---|---|
| `no such table: scanner_scan` or `forensics_evidenceitem` | Run `python manage.py makemigrations scanner forensics audit` then `python manage.py migrate` |
| "larger than the ... limit" | Raise `EVIDENCE_MAX_UPLOAD_BYTES` (evidence) or `NETWORK_MAX_IMPORT_BYTES` (network imports) in `.env`, and any web-server body limit |
| "does not look like an Nmap XML file or a PCAP" | Use `nmap -oX file.xml` output, or an uncompressed .pcap/.pcapng (decompress .gz first) |
| "declares XML entities or DTD content" | Intended protection. Real Nmap output never needs it; re-export from Nmap |
| Capture shows "Partial" | A limit was hit or the file is damaged; the warnings on the import page say which |
| `no such table: network_analysis_networkimport` | Run `python manage.py makemigrations scanner forensics network_analysis audit` then `migrate` |
| Item shows "FAILED: file missing" | The stored file was moved or deleted outside Snake Eyes. Restore it from backup; the failure stays in the custody log |
| Permission error under `evidence_store/` | The user running Django must own that folder, or set `EVIDENCE_ROOT` to a path it can write |
| "not on the authorized target list" | An administrator must add the exact host first (wildcards do not include the bare domain) |
| "resolves to a loopback or private address" | Intended. For your own lab set `SCANNER_LAB_MODE=True` **and** tick "Local lab target" on that one entry |
| "Port 8001 is not permitted" | Put 8001 in the entry's "Extra port" field |
| TLS finding "Certificate verification failed" on your lab | Expected for self-signed certificates; headers are still read over an unverified connection and the finding says so |
| Scan "timed out" | Raise `SCANNER_TIMEOUT` in `.env`, or check the target is reachable |
| `DJANGO_SECRET_KEY is not set` | Only with `DJANGO_DEBUG=False`: set it as an environment variable |

## Legal and ethical use

Only assess systems, networks and files you own or have **explicit written permission** to test. Unauthorized scanning or access is illegal in most jurisdictions. The authorized-target list, the confirmation checkbox and the audit log exist to make that permission explicit and traceable. Snake Eyes is a defensive tool and will not include exploitation, credential theft, stealth or persistence features.
