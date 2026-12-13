"""Professional PDF reports (ReportLab). Renders a stored report snapshot; it never queries live data, so a PDF
always matches the snapshot (and its SHA-256) exactly.

Fonts: the built-in Helvetica family is used so output is identical on Windows, macOS and Linux. Helvetica supports
Western European characters; anything else is replaced with "?" rather than producing a broken file.
"""

from __future__ import annotations

import io
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.platypus import (BaseDocTemplate, Frame, KeepTogether, PageBreak, PageTemplate, Paragraph, Spacer, Table, TableStyle)

from . import summary as summaries

NAVY = colors.HexColor("#050a14")
NAVY_2 = colors.HexColor("#0e1b30")
CYAN = colors.HexColor("#0fa5bb")
CYAN_LIGHT = colors.HexColor("#25e8ff")
INK = colors.HexColor("#14202f")
MUTED = colors.HexColor("#5b6b80")
LINE = colors.HexColor("#c9d5e3")
ZEBRA = colors.HexColor("#f3f7fb")
SEVERITY = {"Critical": colors.HexColor("#c4264a"), "High": colors.HexColor("#d9534f"), "Medium": colors.HexColor("#c98512"),
            "Low": colors.HexColor("#0f8fa3"), "Informational": colors.HexColor("#6b7a90")}

PAGE_W, PAGE_H = A4
MARGIN = 18 * mm
CONTENT_W = PAGE_W - 2 * MARGIN
TAGLINE = "See Threats. Preserve Evidence. Strengthen Security."

KIND_NAMES = {"case": "Case report", "posture": "Security posture summary", "audit": "Audit log report"}


def _t(value) -> str:
    """Text safe for the Helvetica font and for ReportLab's mini-markup."""
    text = "" if value is None else str(value)
    text = text.encode("cp1252", "replace").decode("cp1252")
    return escape(text)


def _styles() -> dict:
    base = dict(fontName="Helvetica", textColor=INK, leading=13.5, fontSize=9.5, alignment=TA_LEFT)
    return {
        "body": ParagraphStyle("body", **base, spaceAfter=5),
        "small": ParagraphStyle("small", **{**base, "fontSize": 8, "leading": 10.5, "textColor": MUTED}),
        "cell": ParagraphStyle("cell", **{**base, "fontSize": 8.2, "leading": 10.4}),
        "cellw": ParagraphStyle("cellw", **{**base, "fontSize": 8.2, "leading": 10.4, "wordWrap": "CJK"}),  # breaks long hashes / URLs
        "head": ParagraphStyle("head", **{**base, "fontName": "Helvetica-Bold", "fontSize": 8.2, "leading": 10, "textColor": colors.white}),
        "h1": ParagraphStyle("h1", **{**base, "fontName": "Helvetica-Bold", "fontSize": 20, "leading": 24, "textColor": colors.white}),
        "h2": ParagraphStyle("h2", **{**base, "fontName": "Helvetica-Bold", "fontSize": 13, "leading": 17, "textColor": NAVY_2, "spaceBefore": 14, "spaceAfter": 6}),
        "h3": ParagraphStyle("h3", **{**base, "fontName": "Helvetica-Bold", "fontSize": 10, "leading": 13, "spaceBefore": 8, "spaceAfter": 3}),
        "lead": ParagraphStyle("lead", **{**base, "fontSize": 10.5, "leading": 15, "spaceAfter": 6}),
        "bullet": ParagraphStyle("bullet", **{**base, "leftIndent": 12, "bulletIndent": 2, "spaceAfter": 3}),
        "figlabel": ParagraphStyle("figlabel", **{**base, "fontSize": 7.5, "leading": 9, "textColor": MUTED}),
        "figvalue": ParagraphStyle("figvalue", **{**base, "fontName": "Helvetica-Bold", "fontSize": 13, "leading": 16, "textColor": NAVY_2}),
    }


S = _styles()


def P(text, style="body") -> Paragraph:
    return Paragraph(_t(text), S[style])


def draw_eye(c, cx: float, cy: float, scale: float = 1.0, on_dark: bool = True) -> None:
    """The Snake Eyes mark: an almond eye with a ringed iris and pupil, drawn as vectors."""
    ring = CYAN_LIGHT if on_dark else CYAN
    c.saveState()
    c.setStrokeColor(ring)
    c.setLineWidth(1.4 * scale)
    w, h = 13 * scale, 6.5 * scale
    path = c.beginPath()
    path.moveTo(cx - w, cy)
    path.curveTo(cx - w * 0.5, cy + h * 1.6, cx + w * 0.5, cy + h * 1.6, cx + w, cy)
    path.curveTo(cx + w * 0.5, cy - h * 1.6, cx - w * 0.5, cy - h * 1.6, cx - w, cy)
    c.drawPath(path, stroke=1, fill=0)
    c.circle(cx, cy, 4.6 * scale, stroke=1, fill=0)
    c.setFillColor(ring)
    c.circle(cx, cy, 2.1 * scale, stroke=0, fill=1)
    c.restoreState()


class NumberedCanvas(rl_canvas.Canvas):
    """Adds 'Page X of Y' (needs the total, so pages are drawn after layout)."""

    def __init__(self, *args, footer_left="", **kwargs):
        super().__init__(*args, **kwargs)
        self._saved = []
        self.footer_left = footer_left

    def showPage(self):
        self._saved.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._saved)
        for state in self._saved:
            self.__dict__.update(state)
            self._footer(total)
            super().showPage()
        super().save()

    def _footer(self, total: int) -> None:
        self.setStrokeColor(LINE)
        self.setLineWidth(0.5)
        self.line(MARGIN, 14 * mm, PAGE_W - MARGIN, 14 * mm)
        self.setFont("Helvetica", 7.5)
        self.setFillColor(MUTED)
        self.drawString(MARGIN, 10 * mm, self.footer_left)
        self.drawRightString(PAGE_W - MARGIN, 10 * mm, f"Page {self._pageNumber} of {total}")


def _page_header(c, doc) -> None:
    """Running header on pages after the first."""
    c.saveState()
    c.setFillColor(NAVY)
    c.rect(0, PAGE_H - 12 * mm, PAGE_W, 12 * mm, stroke=0, fill=1)
    draw_eye(c, MARGIN + 6 * mm, PAGE_H - 6 * mm, 0.55)
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 9)
    c.drawString(MARGIN + 16 * mm, PAGE_H - 7.2 * mm, "SNAKE EYES")
    c.setFont("Helvetica", 8)
    c.setFillColor(CYAN_LIGHT)
    c.drawRightString(PAGE_W - MARGIN, PAGE_H - 7.2 * mm, doc.running_title)
    c.restoreState()


def _first_page(c, doc) -> None:
    c.saveState()
    c.setFillColor(NAVY)
    c.rect(0, PAGE_H - 62 * mm, PAGE_W, 62 * mm, stroke=0, fill=1)
    c.setFillColor(CYAN)
    c.rect(0, PAGE_H - 63.2 * mm, PAGE_W, 1.2 * mm, stroke=0, fill=1)
    draw_eye(c, MARGIN + 9 * mm, PAGE_H - 22 * mm, 1.1)
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 17)
    c.drawString(MARGIN + 26 * mm, PAGE_H - 21 * mm, "SNAKE EYES")
    c.setFont("Helvetica", 8.5)
    c.setFillColor(CYAN_LIGHT)
    c.drawString(MARGIN + 26 * mm, PAGE_H - 27 * mm, TAGLINE)
    c.restoreState()


def _doc(buffer, title: str, footer_left: str) -> BaseDocTemplate:
    doc = BaseDocTemplate(buffer, pagesize=A4, leftMargin=MARGIN, rightMargin=MARGIN, topMargin=18 * mm, bottomMargin=20 * mm,
                          title=title, author="Snake Eyes", subject="Security investigation report", creator="Snake Eyes")
    doc.running_title = title[:80]
    first = Frame(MARGIN, 20 * mm, CONTENT_W, PAGE_H - 20 * mm - 70 * mm, id="first", leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    later = Frame(MARGIN, 20 * mm, CONTENT_W, PAGE_H - 20 * mm - 18 * mm, id="later", leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    doc.addPageTemplates([PageTemplate(id="First", frames=[first], onPage=_first_page, autoNextPageTemplate="Later"),
                          PageTemplate(id="Later", frames=[later], onPage=_page_header)])
    doc.footer_left = footer_left
    return doc


# ---- building blocks --------------------------------------------------------------------------------------
def table(headers, rows, widths, *, wrap_cols=(), sev_col=None, zebra=True):
    """A data table with a navy header, repeating on each page. ``rows`` hold plain strings."""
    data = [[Paragraph(_t(h), S["head"]) for h in headers]]
    for row in rows:
        data.append([Paragraph(_t(v), S["cellw" if i in wrap_cols else "cell"]) for i, v in enumerate(row)])
    total = sum(widths)
    t = Table(data, colWidths=[w / total * CONTENT_W for w in widths], repeatRows=1)
    style = [("BACKGROUND", (0, 0), (-1, 0), NAVY_2), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.25, LINE),
             ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4), ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if zebra:
        style += [("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ZEBRA])]
    if sev_col is not None:
        for r, row in enumerate(rows, start=1):
            colour = SEVERITY.get(str(row[sev_col]))
            if colour is not None:
                style.append(("TEXTCOLOR", (sev_col, r), (sev_col, r), colour))
                data[r][sev_col] = Paragraph(f"<b>{_t(row[sev_col])}</b>", ParagraphStyle("sev", parent=S["cell"], textColor=colour))
    t.setStyle(TableStyle(style))
    return t


def kv_table(pairs, label_w=38 * mm):
    data = [[Paragraph(_t(k), S["figlabel"]), Paragraph(_t(v), S["cellw"])] for k, v in pairs]
    t = Table(data, colWidths=[label_w, CONTENT_W - label_w])
    t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.25, LINE),
                           ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3), ("LEFTPADDING", (0, 0), (-1, -1), 2)]))
    return t


def figure_strip(figures):
    cells = [[Paragraph(_t(label.upper()), S["figlabel"]), Paragraph(_t(value), S["figvalue"])] for label, value in figures]
    row_label = [c[0] for c in cells]
    row_value = [c[1] for c in cells]
    t = Table([row_label, row_value], colWidths=[CONTENT_W / len(figures)] * len(figures))
    t.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.6, LINE), ("LINEAFTER", (0, 0), (-2, -1), 0.4, LINE), ("BACKGROUND", (0, 0), (-1, -1), ZEBRA),
                           ("LEFTPADDING", (0, 0), (-1, -1), 8), ("TOPPADDING", (0, 0), (-1, 0), 6), ("BOTTOMPADDING", (0, -1), (-1, -1), 7),
                           ("LINEABOVE", (0, 0), (-1, 0), 1.4, CYAN)]))
    return t


def severity_bar(counts: dict):
    order = ["Critical", "High", "Medium", "Low", "Informational"]
    data = [[Paragraph(_t(k), S["figlabel"]) for k in order], [Paragraph(f"<b>{counts.get(k, 0)}</b>", ParagraphStyle("v", parent=S["cell"], fontSize=12, leading=14, textColor=SEVERITY[k])) for k in order]]
    t = Table(data, colWidths=[CONTENT_W / 5] * 5)
    t.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.6, LINE), ("LINEAFTER", (0, 0), (-2, -1), 0.4, LINE), ("LEFTPADDING", (0, 0), (-1, -1), 8), ("TOPPADDING", (0, 0), (-1, -1), 4)]))
    return t


def _fmt_time(value) -> str:
    if not value:
        return "n/a"
    try:
        return datetime.fromisoformat(value).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except (TypeError, ValueError):
        return str(value)


def _cover_block(meta: dict, kind: str, title: str):
    """Title text and the identification table that sit just under the banner on page one."""
    return [
        Spacer(1, 0),
        Paragraph(_t(KIND_NAMES.get(kind, "Report").upper()), ParagraphStyle("kind", parent=S["figlabel"], textColor=CYAN, fontSize=8.5, spaceAfter=4, fontName="Helvetica-Bold")),
        Paragraph(_t(title), ParagraphStyle("title", parent=S["h2"], fontSize=17, leading=21, spaceBefore=0, textColor=NAVY)),
        Spacer(1, 6),
        kv_table([("Report ID", meta["report_id"]), ("Generated", _fmt_time(meta["generated_at"])), ("Prepared by", meta["generated_by"] or "unknown"),
                  ("Generator", meta.get("generator", "Snake Eyes")), ("Snapshot SHA-256", meta["sha256"]),
                  ("Snapshot integrity", "Verified at the time of this export: the stored data matches its SHA-256." if meta["intact"] else "WARNING: the stored data no longer matches its SHA-256.")]),
        Spacer(1, 8),
    ]


def _summary_block(kind: str, report: dict):
    s = summaries.build(kind, report)
    out = [Paragraph("Executive summary", S["h2"]), figure_strip(s["figures"]), Spacer(1, 7)]
    out += [P(line, "lead") for line in s["paragraphs"]]
    return out


def _disclaimer(report: dict):
    return [Spacer(1, 10), Paragraph("About this report", S["h3"]), P(report.get("disclaimer", ""), "small")]


# ---- case report --------------------------------------------------------------------------------------------
def _case_story(report: dict, meta: dict):
    case = report["case"]
    story = _cover_block(meta, "case", report["title"]) + _summary_block("case", report)

    story += [Paragraph("Case and investigator information", S["h2"]),
              kv_table([("Case ID", case["id"]), ("Status", case["status"]), ("Priority", case["priority"]), ("Assigned investigator", case.get("assigned_to") or "not assigned"),
                        ("Opened by", case.get("created_by") or "unknown"), ("Opened", _fmt_time(case.get("created_at"))), ("Last updated", _fmt_time(case.get("updated_at"))),
                        ("Closed", _fmt_time(case["closed_at"]) if case.get("closed_at") else "Not closed")])]
    if case.get("description"):
        story += [Paragraph("Description", S["h3"]), P(case["description"])]
    if case.get("resolution"):
        story += [Paragraph("Resolution", S["h3"]), P(case["resolution"])]

    # Findings
    story += [Paragraph("Findings", S["h2"]), Paragraph("Automatic findings from linked scans and network imports", S["h3"]), severity_bar(report.get("related_finding_counts", {}))]
    serious = []
    for scan in report.get("scans", []):
        for f in scan["findings"]:
            if f["severity"] in ("Critical", "High", "Medium"):
                serious.append((f["severity"], f["title"], f"Scan #{scan['id']} {scan['host']}", f.get("remediation", "")))
    for imp in report.get("network_imports", []):
        for f in imp["findings"]:
            if f["severity"] in ("Critical", "High", "Medium"):
                serious.append((f["severity"], f["title"], f"{imp['id']} {f['subject']}", f.get("recommendation", "")))
    rank = {k: i for i, k in enumerate(summaries.SEVERITY_ORDER)}
    serious.sort(key=lambda r: rank.get(r[0], 9))
    if serious:
        story += [Spacer(1, 6), table(["Severity", "Finding", "Source", "Recommendation"], [[a, b, c, d[:300]] for a, b, c, d in serious[:60]], [14, 30, 24, 40], sev_col=0)]
        if len(serious) > 60:
            story.append(P(f"{len(serious) - 60} further Medium-or-higher findings are in the HTML and JSON versions of this report.", "small"))
    else:
        story.append(P("No Medium, High or Critical automatic findings are recorded for the linked items.", "small"))

    story.append(Paragraph("Findings recorded by investigators", S["h3"]))
    if report.get("case_findings"):
        story.append(table(["Severity", "Finding", "Status", "Recorded by"], [[f["severity"], f["title"] + (f": {f['description'][:200]}" if f.get("description") else ""), f["status"], f["recorded_by"]]
                                                                              for f in report["case_findings"]], [13, 52, 14, 21], sev_col=0))
    else:
        story.append(P("No findings have been recorded by investigators.", "small"))

    # Recommendations
    story.append(Paragraph("Recommendations and remediation", S["h2"]))
    if report.get("remediation"):
        story.append(table(["Recommendation", "Status", "Owner", "Due", "For finding"],
                           [[r["recommendation"] + (f": {r['details'][:200]}" if r.get("details") else ""), r["status"] + (" (OVERDUE)" if r.get("overdue") else ""), r.get("owner") or "-",
                             r.get("due_date") or "-", r.get("for_finding") or "-"] for r in report["remediation"]], [38, 14, 13, 12, 23]))
    else:
        story.append(P("No remediation recommendations have been recorded for this case.", "small"))

    # Evidence references
    story.append(Paragraph("Evidence references", S["h2"]))
    if report.get("evidence"):
        story.append(table(["Evidence", "File", "SHA-256", "Integrity", "Custody"],
                           [[e["evidence_id"], f"{e['filename']} ({e['detected_type']}, {e['size_bytes']:,} bytes)", e["sha256"], e["integrity_status"] + (f", verified {_fmt_time(e['last_verified_at'])}" if e.get("last_verified_at") else ""),
                             f"{e['custody_events']} entries, " + ("chain intact" if e.get("custody_chain_intact") else "CHAIN BROKEN")] for e in report["evidence"]], [11, 24, 33, 16, 16], wrap_cols=(1, 2)))
        story.append(P("File timestamps and other metadata can be changed by acquisition or upload. The SHA-256 identifies the exact bytes that were preserved.", "small"))
    else:
        story.append(P("No evidence items are linked to this case.", "small"))

    story.append(Paragraph("Linked scans and network imports", S["h3"]))
    refs = [[f"Scan #{s['id']}", s["host"], s["status"], _fmt_time(s.get("scanned_at"))] for s in report.get("scans", [])]
    refs += [[i["id"], i["file"], i["kind"], _fmt_time(i.get("imported_at"))] for i in report.get("network_imports", [])]
    story.append(table(["Reference", "Target or file", "Type or status", "When"], refs, [16, 44, 20, 20], wrap_cols=(1,)) if refs else P("None linked.", "small"))

    # Case history summary
    timeline = report.get("timeline", [])
    story.append(Paragraph("Case history summary", S["h2"]))
    kinds: dict = {}
    for e in timeline:
        kinds[e["event"]] = kinds.get(e["event"], 0) + 1
    actors: dict = {}
    for e in timeline:
        actors[e["actor"] or "system"] = actors.get(e["actor"] or "system", 0) + 1
    story.append(P(f"{len(timeline)} timeline entries from {_fmt_time(timeline[0]['timestamp']) if timeline else 'n/a'} to {_fmt_time(timeline[-1]['timestamp']) if timeline else 'n/a'}. "
                   "Activity by type: " + (", ".join(f"{k} ({v})" for k, v in sorted(kinds.items(), key=lambda kv: -kv[1])) or "none") + ". "
                   "Investigator activity: " + (", ".join(f"{k} ({v})" for k, v in sorted(actors.items(), key=lambda kv: -kv[1])) or "none") + "."))
    status_changes = [e for e in timeline if e["event"] == "Status changed"]
    if status_changes:
        story += [Paragraph("Status changes", S["h3"]), table(["When (UTC)", "By", "Change"], [[_fmt_time(e["timestamp"]), e["actor"], e["detail"][:220]] for e in status_changes], [20, 14, 66])]
    story += [Paragraph("Full timeline", S["h3"]),
              table(["When (UTC)", "Event", "By", "Detail"], [[_fmt_time(e["timestamp"]), e["event"], e["actor"], e["detail"][:260]] for e in timeline], [17, 17, 12, 54]) if timeline else P("No entries.", "small")]
    if report.get("notes"):
        story.append(Paragraph("Investigator notes", S["h3"]))
        for n in report["notes"][:50]:
            story.append(KeepTogether([P(f"{n['author']}, {_fmt_time(n['created_at'])}", "small"), P(n["body"][:1500])]))
    return story + _disclaimer(report)


def _posture_story(report: dict, meta: dict):
    story = _cover_block(meta, "posture", report["title"]) + _summary_block("posture", report)
    s, e, n, c = report["scanner"], report["evidence"], report["network"], report["cases"]
    story += [Paragraph("Vulnerability scanning", S["h2"]), severity_bar(s["latest_scan_totals"])]
    if s["targets"]:
        story += [Spacer(1, 6), table(["Target", "Scanned (UTC)", "Critical", "High", "Medium", "Low", "Info"],
                                      [[t["host"], _fmt_time(t["scanned_at"]), *[str(t["severity_counts"].get(k, 0)) for k in summaries.SEVERITY_ORDER]] for t in s["targets"]], [30, 22, 9, 9, 10, 9, 9])]
    else:
        story.append(P("No completed scans are recorded.", "small"))
    story += [Paragraph("Evidence integrity", S["h2"]),
              kv_table([("Items", e["total"]), ("Verified", e["verified"]), ("Not yet verified", e["not_yet_verified"]), ("Failed or missing", e["failed_or_missing"]),
                        ("File-type mismatches", e["type_mismatches"]), ("High risk", e["high_risk"])])]
    if e["needs_attention"]:
        story.append(table(["Evidence", "File", "Integrity"], [[x["evidence_id"], x["filename"], x["integrity_status"]] for x in e["needs_attention"]], [16, 52, 32], wrap_cols=(1,)))
    story.append(Paragraph("Network exposure", S["h2"]))
    story.append(table(["Rule", "Finding", "Severity", "Count"], [[t["rule"], t["title"], t["severity"], str(t["occurrences"])] for t in n["top_findings"]], [20, 50, 15, 10], sev_col=2)
                 if n["top_findings"] else P("No Medium-or-higher network findings are recorded.", "small"))
    story.append(Paragraph("Cases", S["h2"]))
    story.append(kv_table([("Total", c["total"]), ("Active", c["active"]), ("Open remediation items", c["open_remediation"])] + [(k, v) for k, v in c["by_status"].items()]))
    if c["urgent_open"]:
        story += [Paragraph("High and Critical priority cases", S["h3"]), table(["Case", "Title", "Status", "Priority", "Assigned"], [[x["id"], x["title"], x["status"], x["priority"], x["assigned_to"] or "-"] for x in c["urgent_open"]], [14, 40, 14, 12, 20], sev_col=3)]
    if c["overdue_remediation"]:
        story += [Paragraph("Overdue remediation", S["h3"]), table(["Case", "Recommendation", "Due"], [[x["case"], x["recommendation"], x["due_date"] or "-"] for x in c["overdue_remediation"]], [16, 66, 18])]
    return story + _disclaimer(report)


def _audit_story(report: dict, meta: dict):
    story = _cover_block(meta, "audit", report["title"]) + _summary_block("audit", report)
    if report.get("summary"):
        story += [Paragraph("Events by type", S["h2"]), table(["Event type", "Count"], [[k, str(v)] for k, v in report["summary"].items()], [80, 20])]
    events = report.get("events", [])
    story.append(Paragraph("Events", S["h2"]))
    cap = 400
    story.append(table(["When (UTC)", "User", "Event", "Target", "Detail", "IP"], [[_fmt_time(x["timestamp"]), x["actor"], x["action"], x["target"], x["detail"][:140], x["ip"] or ""] for x in events[:cap]],
                       [15, 11, 17, 14, 33, 10], wrap_cols=(5,)) if events else P("No events in this period.", "small"))
    if len(events) > cap:
        story.append(P(f"Showing the first {cap} of {len(events)} stored events. The JSON export contains all stored events.", "small"))
    return story + _disclaimer(report)


STORIES = {"case": _case_story, "posture": _posture_story, "audit": _audit_story}


def render_pdf(*, kind: str, report: dict, report_id: str, generated_at: str, generated_by: str, sha256: str, intact: bool) -> bytes:
    """Return the PDF bytes for a stored report snapshot."""
    meta = {"report_id": report_id, "generated_at": generated_at, "generated_by": generated_by, "sha256": sha256, "intact": intact,
            "generator": report.get("generator", "Snake Eyes")}
    buffer = io.BytesIO()
    footer = f"{report_id}  |  Snake Eyes  |  Confidential: handle according to your organisation's policy"
    doc = _doc(buffer, f"{report_id} {report['title']}", footer)
    doc.build(STORIES[kind](report, meta), canvasmaker=lambda *a, **k: NumberedCanvas(*a, footer_left=footer, **k))
    return buffer.getvalue()
