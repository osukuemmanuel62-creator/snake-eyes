"""Security checks. Pure Python: they inspect already-collected HTTP data only.

Every check has a registry entry (what it tests, why it matters, how to fix it and a
command to reproduce it by hand). A finding is only created when the data collected
by the engine actually shows the problem; nothing is guessed or simulated.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from string import Template
from urllib.parse import urlsplit

INFO, LOW, MEDIUM, HIGH, CRITICAL = 0, 1, 2, 3, 4
SEVERITY_NAMES = {0: "Informational", 1: "Low", 2: "Medium", 3: "High", 4: "Critical"}

# Honest scope statement shown in the UI and in every report.
NOT_TESTED = [
    "Application vulnerabilities such as SQL injection, cross-site scripting or broken authentication.",
    "Legacy TLS protocol versions and weak cipher suites the server may still accept (only the negotiated session is inspected).",
    "Certificate revocation status and full certificate-chain quality beyond Python's standard verification.",
    "Anything behind a login, and pages other than the one requested (plus its redirects).",
    "Server software vulnerabilities: version strings are reported when disclosed but are not matched against CVE databases.",
]


# --------------------------------------------------------------------------
# Data structures shared with the engine
# --------------------------------------------------------------------------
@dataclass
class HopRecord:
    url: str
    scheme: str
    host: str
    port: int
    status: int
    reason: str
    ip: str
    elapsed_ms: int
    headers: list[tuple[str, str]]
    location: str = ""
    tls: dict | None = None
    body_bytes: int = 0
    truncated: bool = False

    def header_values(self, name: str) -> list[str]:
        name = name.lower()
        return [v for k, v in self.headers if k.lower() == name]

    def header(self, name: str) -> str | None:
        values = self.header_values(name)
        return values[0] if values else None


@dataclass
class AnalysisContext:
    start_url: str
    hops: list[HopRecord]
    tls_verify_error: str | None = None
    blocked_redirect: tuple[str, str] | None = None  # (url, reason)
    downgrade: tuple[str, str] | None = None  # (from_url, to_url)
    redirect_limit: int | None = None  # set when the limit was hit
    redirect_loop: bool = False

    @property
    def final(self) -> HopRecord:
        return self.hops[-1]

    @property
    def start_scheme(self) -> str:
        return urlsplit(self.start_url).scheme

    @property
    def tls_hop(self) -> HopRecord | None:
        for hop in reversed(self.hops):
            if hop.scheme == "https":
                return hop
        return None


@dataclass
class CheckRecord:
    id: str
    title: str
    outcome: str  # pass | fail | skipped
    detail: str = ""


@dataclass
class FindingData:
    check_id: str
    subject: str
    title: str
    severity: int
    description: str
    impact: str
    remediation: str
    evidence: str
    reproduce: str


# --------------------------------------------------------------------------
# Registry
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class CheckDef:
    title: str
    tests: str  # what exactly is tested
    severity: int
    description: str
    impact: str
    remediation: str
    reproduce: str  # string.Template with $url $start_url $host $port $header


_HDR = "curl -s -D - -o /dev/null $url | grep -i '^$header'"

CHECKS: dict[str, CheckDef] = {
    "https.used": CheckDef(
        "Site is served over HTTPS",
        "The scheme of the final URL, after following authorized redirects, is https.",
        HIGH,
        "The content was delivered over plain, unencrypted HTTP.",
        "Anyone on the network path can read or alter traffic, including cookies and form data.",
        "Serve the site over HTTPS with a valid certificate and redirect all HTTP requests to HTTPS.",
        "curl -sIL --max-redirs 5 -o /dev/null -w '%{url_effective} %{http_code}\\n' $start_url",
    ),
    "redirect.downgrade": CheckDef(
        "No redirect from HTTPS to HTTP",
        "No redirect hop moves from an https:// URL to an http:// URL.",
        HIGH,
        "A secure page redirects the visitor to an unencrypted HTTP address.",
        "The protection of HTTPS is lost at that point and traffic can be intercepted or modified.",
        "Make redirects keep or upgrade the scheme. Never redirect to http:// URLs.",
        "curl -sIL --max-redirs 5 $start_url | grep -iE '^(HTTP|location)'",
    ),
    "redirect.blocked": CheckDef(
        "Redirects stay inside the authorized scope",
        "Every redirect target is checked against the authorized target list and the network safety rules before it is followed.",
        INFO,
        "A redirect pointed to a destination that is outside the authorized scope or blocked by the network safety rules, so the scanner did not follow it.",
        "This is a scan-scope note, not a vulnerability. The header and cookie results below describe the last response that was received, which is the redirect itself.",
        "To assess the redirect target, add it to the authorized target list (with written permission) and scan again.",
        "curl -sIL --max-redirs 5 $start_url | grep -iE '^(HTTP|location)'",
    ),
    "redirect.limit": CheckDef(
        "Redirect chain is short and finite",
        "The redirect chain ends within the configured hop limit and does not loop.",
        LOW,
        "The redirect chain is too long or loops back to an earlier URL.",
        "Browsers give up on long or looping redirects, which breaks access and can hide misconfiguration.",
        "Shorten the chain to a single redirect and remove loops.",
        "curl -sIL --max-redirs 10 -o /dev/null -w '%{num_redirects} redirects\\n' $start_url",
    ),
    "tls.certificate": CheckDef(
        "TLS certificate is valid and trusted",
        "Python's default TLS verification (trusted issuer, host name match, validity dates) succeeds.",
        HIGH,
        "The server's TLS certificate could not be verified.",
        "Visitors see browser warnings and cannot be sure they are talking to the real server, which enables impersonation.",
        "Install a certificate from a trusted authority that matches the host name, with the full chain, and renew it before it expires.",
        "curl -sS -o /dev/null $url",
    ),
    "tls.expiry": CheckDef(
        "TLS certificate is not close to expiry",
        "Days remaining before the verified certificate expires (alerts at 30 days or fewer).",
        MEDIUM,
        "The TLS certificate expires soon.",
        "Once it expires, browsers block access and trust in the site breaks.",
        "Renew the certificate now and automate renewal (for example with ACME/Let's Encrypt).",
        "openssl s_client -connect $host:$port -servername $host </dev/null 2>/dev/null | openssl x509 -noout -enddate",
    ),
    "tls.protocol": CheckDef(
        "Negotiated TLS version is modern",
        "The TLS version negotiated with the scanner is TLS 1.2 or TLS 1.3. Legacy versions the server might also accept are not probed.",
        MEDIUM,
        "The connection was negotiated with an outdated TLS version.",
        "Old protocol versions have known weaknesses that can allow decryption or downgrade attacks.",
        "Allow only TLS 1.2 and TLS 1.3 on the server or load balancer.",
        "openssl s_client -connect $host:$port -servername $host </dev/null 2>/dev/null | grep -i 'Protocol'",
    ),
    "hdr.csp": CheckDef(
        "Content-Security-Policy header present",
        "The response contains an enforcing Content-Security-Policy header.",
        MEDIUM,
        "No enforcing Content-Security-Policy header was returned.",
        "Without CSP, an injected script runs with the full power of the page, which makes cross-site scripting far more damaging.",
        "Define a CSP that limits script, style and frame sources, starting with default-src 'self'. Use Content-Security-Policy-Report-Only to trial it first.",
        _HDR.replace("$header", "content-security-policy"),
    ),
    "hdr.csp_weak": CheckDef(
        "Content-Security-Policy does not allow unsafe script sources",
        "script-src (or default-src as fallback) is examined for 'unsafe-inline' (without a nonce, hash or 'strict-dynamic'), 'unsafe-eval' and the bare wildcard *.",
        LOW,
        "The Content-Security-Policy permits script sources that largely cancel its protection.",
        "Attackers who can inject markup may still execute script despite the policy.",
        "Remove 'unsafe-inline', 'unsafe-eval' and wildcards from script sources. Use nonces or hashes for inline scripts.",
        _HDR.replace("$header", "content-security-policy"),
    ),
    "hdr.hsts": CheckDef(
        "Strict-Transport-Security (HSTS) header present",
        "For HTTPS responses, an HSTS header with max-age of at least 180 days (15552000 seconds).",
        MEDIUM,
        "The HTTPS response has no, or a too short, Strict-Transport-Security header.",
        "Browsers may still make a first request over HTTP, where an attacker can strip HTTPS (SSL-stripping) and intercept sessions.",
        "Send Strict-Transport-Security: max-age=31536000; includeSubDomains once the whole site works over HTTPS.",
        _HDR.replace("$header", "strict-transport-security"),
    ),
    "hdr.xcto": CheckDef(
        "X-Content-Type-Options: nosniff present",
        "The X-Content-Type-Options header equals nosniff.",
        LOW,
        "The X-Content-Type-Options: nosniff header is missing or has another value.",
        "Browsers may guess content types and execute uploaded files as script (MIME sniffing).",
        "Send X-Content-Type-Options: nosniff on all responses.",
        _HDR.replace("$header", "x-content-type-options"),
    ),
    "hdr.xfo": CheckDef(
        "Clickjacking protection present",
        "X-Frame-Options is DENY or SAMEORIGIN, or the CSP has a frame-ancestors directive.",
        MEDIUM,
        "The page can be embedded in frames on other sites.",
        "Attackers can overlay invisible frames to trick users into clicking (clickjacking).",
        "Send Content-Security-Policy: frame-ancestors 'none' (or 'self'), and optionally X-Frame-Options: DENY for old browsers.",
        _HDR.replace("$header", "x-frame-options"),
    ),
    "hdr.referrer": CheckDef(
        "Referrer-Policy header present and not leaky",
        "A Referrer-Policy header exists and is not unsafe-url or no-referrer-when-downgrade.",
        LOW,
        "The Referrer-Policy header is missing or sends full URLs to other sites.",
        "Full page URLs, which may contain tokens or personal data, can leak to third parties via the Referer header.",
        "Send Referrer-Policy: strict-origin-when-cross-origin (or stricter).",
        _HDR.replace("$header", "referrer-policy"),
    ),
    "hdr.permissions": CheckDef(
        "Permissions-Policy header present",
        "The response contains a Permissions-Policy header.",
        INFO,
        "No Permissions-Policy header was returned.",
        "Browser features such as camera, microphone and geolocation are not explicitly restricted for this page and embedded content.",
        "Send a Permissions-Policy that disables features the site does not use, for example: camera=(), microphone=(), geolocation=().",
        _HDR.replace("$header", "permissions-policy"),
    ),
    "info.disclosure": CheckDef(
        "Technology and version disclosure headers",
        "Server (with a version number), X-Powered-By, X-AspNet-Version, X-AspNetMvc-Version and X-Generator headers.",
        INFO,
        "A response header reveals server software or version details.",
        "Version details help attackers pick known exploits for your exact software.",
        "Remove or genericise these headers in the web server or framework configuration.",
        "curl -s -D - -o /dev/null $url | grep -iE '^(server|x-powered-by|x-aspnet|x-generator)'",
    ),
    "cookie.secure": CheckDef(
        "Cookies carry the Secure attribute",
        "Every Set-Cookie header seen during the scan includes Secure.",
        MEDIUM,
        "A cookie is missing the Secure attribute.",
        "The cookie can be sent over unencrypted HTTP, where it can be stolen. For session cookies this means account takeover.",
        "Add the Secure attribute to every cookie (and serve the site only over HTTPS).",
        "curl -s -D - -o /dev/null $url | grep -i '^set-cookie'",
    ),
    "cookie.httponly": CheckDef(
        "Cookies carry the HttpOnly attribute",
        "Every Set-Cookie header seen during the scan includes HttpOnly.",
        LOW,
        "A cookie is missing the HttpOnly attribute.",
        "Page scripts can read the cookie, so cross-site scripting can steal it. Some cookies (such as CSRF tokens) are intentionally readable, so review each one.",
        "Add HttpOnly to cookies that scripts do not need to read, especially session cookies.",
        "curl -s -D - -o /dev/null $url | grep -i '^set-cookie'",
    ),
    "cookie.samesite": CheckDef(
        "Cookies declare a SameSite policy",
        "Every Set-Cookie header seen during the scan includes SameSite (Lax, Strict or None).",
        LOW,
        "A cookie does not declare a SameSite attribute.",
        "Browser defaults vary. An explicit policy reduces cross-site request forgery and cross-site tracking risk.",
        "Set SameSite=Lax (or Strict) on cookies. Use SameSite=None only with Secure and only where cross-site use is required.",
        "curl -s -D - -o /dev/null $url | grep -i '^set-cookie'",
    ),
    "cookie.samesite_none": CheckDef(
        "SameSite=None cookies are also Secure",
        "Cookies with SameSite=None must also carry Secure.",
        MEDIUM,
        "A cookie sets SameSite=None without Secure.",
        "Modern browsers reject such cookies, so functionality breaks, and where accepted they are sent cross-site over HTTP.",
        "Add the Secure attribute or use SameSite=Lax.",
        "curl -s -D - -o /dev/null $url | grep -i '^set-cookie'",
    ),
}

# Order in which checks run and are listed.
CHECK_ORDER = list(CHECKS)


def catalog() -> list[dict]:
    """Transparent list of what the scanner tests (shown on the scanner page)."""
    return [
        {"id": cid, "title": d.title, "tests": d.tests, "severity": SEVERITY_NAMES[d.severity]}
        for cid, d in CHECKS.items()
    ]


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def _clip(text: str, limit: int = 300) -> str:
    text = text.replace("\r", " ").replace("\n", " ")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _reproduce(check_id: str, ctx: AnalysisContext) -> str:
    final = ctx.final
    hop = ctx.tls_hop or final
    return Template(CHECKS[check_id].reproduce).safe_substitute(
        url=shlex.quote(final.url),
        start_url=shlex.quote(ctx.start_url),
        host=shlex.quote(hop.host),
        port=hop.port,
    )


def _finding(
    ctx: AnalysisContext,
    check_id: str,
    evidence: str,
    *,
    severity: int | None = None,
    subject: str = "",
    title: str | None = None,
    description: str | None = None,
) -> FindingData:
    d = CHECKS[check_id]
    return FindingData(
        check_id=check_id,
        subject=subject,
        title=title or d.title,
        severity=d.severity if severity is None else severity,
        description=description or d.description,
        impact=d.impact,
        remediation=d.remediation,
        evidence=_clip(evidence, 600),
        reproduce=_reproduce(check_id, ctx),
    )


class _Run:
    """Collects check records and findings while the analysers run."""

    def __init__(self, ctx: AnalysisContext):
        self.ctx = ctx
        self.checks: list[CheckRecord] = []
        self.findings: list[FindingData] = []

    def record(self, check_id: str, outcome: str, detail: str = "") -> None:
        self.checks.append(CheckRecord(check_id, CHECKS[check_id].title, outcome, detail))

    def fail(self, check_id: str, evidence: str, **kw) -> None:
        self.findings.append(_finding(self.ctx, check_id, evidence, **kw))


# --------------------------------------------------------------------------
# Analysers
# --------------------------------------------------------------------------
def _check_transport(run: _Run) -> None:
    ctx = run.ctx
    final = ctx.final
    if final.scheme == "https":
        run.record("https.used", "pass", f"Final URL uses HTTPS ({final.url}).")
    else:
        started_http = ctx.start_scheme == "http"
        title = "HTTP does not redirect to HTTPS" if started_http else None
        run.record("https.used", "fail", f"Final URL uses plain HTTP ({final.url}).")
        run.fail(
            "https.used",
            f"Final URL {final.url} answered with HTTP {final.status} over an unencrypted connection.",
            title=title,
        )

    if ctx.downgrade:
        run.record("redirect.downgrade", "fail", "A redirect moved from HTTPS to HTTP.")
        run.fail("redirect.downgrade", f"Redirect from {ctx.downgrade[0]} to {ctx.downgrade[1]}.")
    else:
        run.record("redirect.downgrade", "pass", "No HTTPS-to-HTTP redirect.")

    if ctx.blocked_redirect:
        url, reason = ctx.blocked_redirect
        run.record("redirect.blocked", "fail", f"Redirect not followed: {reason}")
        run.fail("redirect.blocked", f"Redirect target {url} was not followed. Reason: {reason}")
    elif len(ctx.hops) > 1:
        run.record("redirect.blocked", "pass", "All redirects stayed within the authorized scope.")
    else:
        run.record("redirect.blocked", "skipped", "No redirects occurred.")

    if ctx.redirect_limit is not None or ctx.redirect_loop:
        what = "looped back to an earlier URL" if ctx.redirect_loop else f"exceeded {ctx.redirect_limit} redirects"
        run.record("redirect.limit", "fail", f"Redirect chain {what}.")
        run.fail("redirect.limit", f"The redirect chain {what} (chain: " + " -> ".join(h.url for h in ctx.hops) + ").")
    elif len(ctx.hops) > 1:
        run.record("redirect.limit", "pass", f"Chain ended after {len(ctx.hops) - 1} redirect(s).")
    else:
        run.record("redirect.limit", "skipped", "No redirects occurred.")


def _check_tls(run: _Run) -> None:
    ctx = run.ctx
    hop = ctx.tls_hop
    if hop is None:
        for cid in ("tls.certificate", "tls.expiry", "tls.protocol"):
            run.record(cid, "skipped", "No HTTPS connection was made.")
        return

    if ctx.tls_verify_error:
        run.record("tls.certificate", "fail", ctx.tls_verify_error)
        run.fail("tls.certificate", ctx.tls_verify_error + " Headers were then read over an unverified connection.")
        run.record("tls.expiry", "skipped", "Certificate details are unavailable without verification.")
    else:
        run.record("tls.certificate", "pass", "Certificate verified successfully.")
        days = (hop.tls or {}).get("days_remaining")
        if days is None:
            run.record("tls.expiry", "skipped", "Expiry date not available.")
        elif days <= 30:
            sev = HIGH if days <= 14 else MEDIUM
            run.record("tls.expiry", "fail", f"Certificate expires in {days} day(s).")
            run.fail("tls.expiry", f"Certificate expires {hop.tls.get('not_after', '')} ({days} day(s) remaining).", severity=sev)
        else:
            run.record("tls.expiry", "pass", f"Certificate valid for another {days} day(s).")

    proto = (hop.tls or {}).get("protocol")
    cipher = (hop.tls or {}).get("cipher", "")
    if proto in ("TLSv1.2", "TLSv1.3"):
        run.record("tls.protocol", "pass", f"Negotiated {proto} ({cipher}).")
    elif proto:
        run.record("tls.protocol", "fail", f"Negotiated {proto}.")
        run.fail("tls.protocol", f"The connection negotiated {proto} with cipher {cipher}.")
    else:
        run.record("tls.protocol", "skipped", "Protocol version not available.")


def _csp_directives(value: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.strip().split()
        if tokens:
            out.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return out


def _check_headers(run: _Run) -> None:
    final = run.ctx.final
    scheme = final.scheme

    # --- CSP -------------------------------------------------------------
    csp = final.header("content-security-policy")
    directives: dict[str, list[str]] = {}
    if csp is None:
        report_only = final.header("content-security-policy-report-only")
        evidence = "No Content-Security-Policy header in the response."
        if report_only is not None:
            evidence = "Only Content-Security-Policy-Report-Only is set; it reports violations but does not block them."
        run.record("hdr.csp", "fail", evidence)
        run.fail("hdr.csp", evidence)
        run.record("hdr.csp_weak", "skipped", "No enforcing CSP to examine.")
    else:
        directives = _csp_directives(csp)
        run.record("hdr.csp", "pass", "Content-Security-Policy is present.")
        script_src = directives.get("script-src", directives.get("default-src", []))
        weak = []
        has_modern = any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) or t == "'strict-dynamic'" for t in script_src)
        if "'unsafe-inline'" in script_src and not has_modern:
            weak.append("'unsafe-inline'")
        if "'unsafe-eval'" in script_src:
            weak.append("'unsafe-eval'")
        if "*" in script_src:
            weak.append("wildcard *")
        if weak:
            run.record("hdr.csp_weak", "fail", "Script sources allow " + ", ".join(weak) + ".")
            run.fail("hdr.csp_weak", f"Content-Security-Policy: {csp}", description=f"The policy allows {', '.join(weak)} for scripts.")
        else:
            run.record("hdr.csp_weak", "pass", "No unsafe script sources found.")

    # --- HSTS ------------------------------------------------------------
    if scheme != "https":
        run.record("hdr.hsts", "skipped", "Not applicable: the final response was not served over HTTPS.")
    else:
        hsts = final.header("strict-transport-security")
        if hsts is None:
            run.record("hdr.hsts", "fail", "Header missing.")
            run.fail("hdr.hsts", "No Strict-Transport-Security header in the HTTPS response.")
        else:
            match = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
            if not match:
                run.record("hdr.hsts", "fail", "max-age directive missing or invalid.")
                run.fail("hdr.hsts", f"Strict-Transport-Security: {hsts}", severity=LOW)
            elif int(match.group(1)) < 15552000:
                run.record("hdr.hsts", "fail", f"max-age is only {match.group(1)} seconds.")
                run.fail("hdr.hsts", f"Strict-Transport-Security: {hsts}", severity=LOW)
            else:
                run.record("hdr.hsts", "pass", f"max-age={match.group(1)}.")

    # --- X-Content-Type-Options -----------------------------------------
    xcto = final.header("x-content-type-options")
    if xcto is not None and xcto.strip().lower() == "nosniff":
        run.record("hdr.xcto", "pass", "nosniff is set.")
    else:
        evidence = "Header missing." if xcto is None else f"X-Content-Type-Options: {xcto}"
        run.record("hdr.xcto", "fail", evidence)
        run.fail("hdr.xcto", evidence)

    # --- Clickjacking ----------------------------------------------------
    xfo = final.header("x-frame-options")
    if "frame-ancestors" in directives:
        run.record("hdr.xfo", "pass", "CSP frame-ancestors is set.")
    elif xfo is not None and xfo.strip().upper() in ("DENY", "SAMEORIGIN"):
        run.record("hdr.xfo", "pass", f"X-Frame-Options: {xfo.strip()}.")
    elif xfo is not None:
        run.record("hdr.xfo", "fail", f"Unsupported value: {xfo}")
        run.fail("hdr.xfo", f"X-Frame-Options: {xfo}", severity=LOW,
                 description="X-Frame-Options has a value browsers do not honour (ALLOW-FROM is obsolete).")
    else:
        run.record("hdr.xfo", "fail", "Neither X-Frame-Options nor CSP frame-ancestors is set.")
        run.fail("hdr.xfo", "Neither X-Frame-Options nor a CSP frame-ancestors directive was returned.")

    # --- Referrer-Policy -------------------------------------------------
    rp = final.header("referrer-policy")
    if rp is None:
        run.record("hdr.referrer", "fail", "Header missing.")
        run.fail("hdr.referrer", "No Referrer-Policy header in the response.")
    else:
        tokens = [t.strip().lower() for t in rp.split(",") if t.strip()]
        effective = tokens[-1] if tokens else ""
        if effective in ("unsafe-url", "no-referrer-when-downgrade"):
            run.record("hdr.referrer", "fail", f"Policy {effective} leaks full URLs.")
            run.fail("hdr.referrer", f"Referrer-Policy: {rp}", description="The Referrer-Policy sends the full URL to other sites.")
        else:
            run.record("hdr.referrer", "pass", f"Referrer-Policy: {rp}.")

    # --- Permissions-Policy ---------------------------------------------
    if final.header("permissions-policy") is None:
        run.record("hdr.permissions", "fail", "Header missing.")
        run.fail("hdr.permissions", "No Permissions-Policy header in the response.")
    else:
        run.record("hdr.permissions", "pass", "Permissions-Policy is present.")

    # --- Information disclosure ------------------------------------------
    disclosed = []
    server = final.header("server")
    if server and re.search(r"\d+\.\d+|/\d", server):
        disclosed.append(("Server", server))
    for name in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        value = final.header(name)
        if value:
            disclosed.append((name, value))
    if disclosed:
        run.record("info.disclosure", "fail", ", ".join(n for n, _ in disclosed) + " disclosed.")
        for name, value in disclosed:
            run.fail("info.disclosure", f"{name}: {value}", subject=name.lower())
    else:
        run.record("info.disclosure", "pass", "No version-disclosing headers found.")


_SENSITIVE_RE = re.compile(r"sess|sid|auth|token|jwt|login|sso|remember", re.I)


def _is_sensitive(name: str) -> bool:
    lowered = name.lower()
    return not ("csrf" in lowered or "xsrf" in lowered) and bool(_SENSITIVE_RE.search(lowered))


def parse_set_cookie(header: str) -> dict | None:
    """Parse one Set-Cookie header. The cookie VALUE is deliberately discarded."""
    parts = [p.strip() for p in header.split(";")]
    if not parts or "=" not in parts[0]:
        return None
    name = parts[0].split("=", 1)[0].strip()
    if not name:
        return None
    attrs: dict[str, str] = {}
    for part in parts[1:]:
        key, _, value = part.partition("=")
        if key.strip():
            attrs[key.strip().lower()] = value.strip()
    shown = [f"{name}=[value not stored]"] + [p for p in parts[1:] if p]
    return {"name": name, "attrs": attrs, "shown": "; ".join(shown)}


def _check_cookies(run: _Run) -> None:
    cookies: dict[str, dict] = {}
    for hop in run.ctx.hops:
        for raw in hop.header_values("set-cookie"):
            parsed = parse_set_cookie(raw)
            if parsed:
                cookies[parsed["name"]] = parsed

    ids = ("cookie.secure", "cookie.httponly", "cookie.samesite", "cookie.samesite_none")
    if not cookies:
        for cid in ids:
            run.record(cid, "skipped", "No cookies were set during the scan.")
        return

    flagged = {cid: [] for cid in ids}
    for name, cookie in cookies.items():
        attrs, shown = cookie["attrs"], cookie["shown"]
        sensitive = _is_sensitive(name)
        samesite = attrs.get("samesite", "").lower()
        if "secure" not in attrs:
            flagged["cookie.secure"].append(name)
            run.fail("cookie.secure", shown, subject=name, severity=HIGH if sensitive else MEDIUM,
                     title=f"Cookie '{name}' is missing the Secure attribute")
        if "httponly" not in attrs:
            flagged["cookie.httponly"].append(name)
            run.fail("cookie.httponly", shown, subject=name, severity=MEDIUM if sensitive else LOW,
                     title=f"Cookie '{name}' is missing the HttpOnly attribute")
        if "samesite" not in attrs:
            flagged["cookie.samesite"].append(name)
            run.fail("cookie.samesite", shown, subject=name, title=f"Cookie '{name}' has no SameSite attribute")
        elif samesite == "none" and "secure" not in attrs:
            flagged["cookie.samesite_none"].append(name)
            run.fail("cookie.samesite_none", shown, subject=name,
                     title=f"Cookie '{name}' uses SameSite=None without Secure")

    for cid in ids:
        if flagged[cid]:
            run.record(cid, "fail", "Affected cookies: " + ", ".join(sorted(flagged[cid])))
        else:
            run.record(cid, "pass", f"All {len(cookies)} cookie(s) are fine for this check.")


def analyze(ctx: AnalysisContext) -> tuple[list[CheckRecord], list[FindingData]]:
    """Run every check against the collected data."""
    run = _Run(ctx)
    _check_transport(run)
    _check_tls(run)
    _check_headers(run)
    _check_cookies(run)
    order = {cid: i for i, cid in enumerate(CHECK_ORDER)}
    run.checks.sort(key=lambda c: order[c.id])
    run.findings.sort(key=lambda f: (-f.severity, order[f.check_id], f.subject))
    return run.checks, run.findings
