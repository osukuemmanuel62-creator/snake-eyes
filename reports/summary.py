"""Executive summaries written from a report snapshot (pure Python, no Django, no reportlab).

Every sentence is built from numbers in the snapshot. Nothing is estimated and nothing is invented: when a number
is zero or missing the sentence says so.
"""

from __future__ import annotations

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]


def _plural(n: int, word: str, plural: str | None = None) -> str:
    return f"{n} {word if n == 1 else (plural or word + 's')}"


def _severity_phrase(counts: dict) -> str:
    parts = [f"{counts.get(label, 0)} {label}" for label in SEVERITY_ORDER if counts.get(label, 0)]
    return ", ".join(parts)


def case_summary(report: dict) -> dict:
    case = report["case"]
    scans, imports, evidence = report.get("scans", []), report.get("network_imports", []), report.get("evidence", [])
    counts = report.get("related_finding_counts", {})
    total_auto = sum(counts.values())
    case_findings = report.get("case_findings", [])
    open_findings = [f for f in case_findings if f.get("status") in ("Open", "Confirmed")]
    remediation = report.get("remediation", [])
    open_rem = [r for r in remediation if r.get("status") in ("To do", "In progress")]
    overdue = [r for r in remediation if r.get("overdue")]

    lines = [
        f"{case['id']} \"{case['title']}\" is {case['status'].lower()} with {case['priority'].lower()} priority"
        + (f" and is assigned to {case['assigned_to']}." if case.get("assigned_to") else " and is not assigned to an investigator."),
        f"It links {_plural(len(scans), 'vulnerability scan')}, {_plural(len(imports), 'network import')} and {_plural(len(evidence), 'evidence item')}.",
    ]
    if total_auto:
        lines.append(f"Automatic checks in the linked scans and network imports recorded {_plural(total_auto, 'finding')}: {_severity_phrase(counts)}.")
    elif scans or imports:
        lines.append("Automatic checks in the linked scans and network imports recorded no findings.")
    if case_findings:
        lines.append(f"The investigators recorded {_plural(len(case_findings), 'finding')}; {len(open_findings)} "
                     f"{'is' if len(open_findings) == 1 else 'are'} still open or confirmed.")
    if remediation:
        lines.append(f"{_plural(len(remediation), 'remediation recommendation')} {'is' if len(remediation) == 1 else 'are'} recorded: "
                     f"{len(open_rem)} not yet done" + (f", {len(overdue)} overdue." if overdue else "."))
    if evidence:
        bad = [e for e in evidence if str(e.get("integrity_status", "")).startswith("FAILED")]
        unverified = [e for e in evidence if e.get("integrity_status") == "Not yet verified"]
        broken = [e for e in evidence if e.get("custody_chain_intact") is False]
        if bad or broken:
            lines.append(f"ATTENTION: {len(bad)} evidence item(s) failed their integrity check and {len(broken)} have a chain-of-custody record that does not verify.")
        elif unverified:
            lines.append(f"{len(unverified)} of {len(evidence)} evidence item(s) have not yet had their integrity re-verified; the others verified correctly.")
        else:
            lines.append(f"All {len(evidence)} evidence item(s) were last verified as intact and their custody records verify.")
    if case.get("closed_at") and case.get("resolution"):
        lines.append(f"The case was closed with this resolution: {case['resolution']}")

    figures = [("Status", case["status"]), ("Priority", case["priority"]), ("Findings", str(total_auto + len(case_findings))),
               ("Evidence", str(len(evidence))), ("Open actions", str(len(open_rem)))]
    return {"paragraphs": lines, "figures": figures}


def posture_summary(report: dict) -> dict:
    s, e, n, c = report["scanner"], report["evidence"], report["network"], report["cases"]
    totals = s.get("latest_scan_totals", {})
    lines = [
        f"{_plural(s['targets_assessed'], 'authorized target')} {'has' if s['targets_assessed'] == 1 else 'have'} a completed scan "
        f"({_plural(s['total_scans'], 'scan')} recorded in all)."
    ]
    if sum(totals.values()):
        lines.append(f"The latest scan of each target shows {_plural(sum(totals.values()), 'finding')}: {_severity_phrase(totals)}.")
    else:
        lines.append("The latest scan of each target shows no findings." if s["targets_assessed"] else "No completed scans are recorded yet.")
    lines.append(f"The evidence vault holds {_plural(e['total'], 'item')}: {e['verified']} verified, {e['not_yet_verified']} not yet verified, "
                 f"{e['failed_or_missing']} failed or missing, {e['type_mismatches']} with a file-type mismatch.")
    lines.append(f"{_plural(n['imports'], 'network import')} cover {_plural(n['hosts_up'], 'host')} that were up; "
                 f"{n['medium_or_higher_findings']} finding(s) rated Medium or higher.")
    lines.append(f"There are {c['total']} case(s), {c['active']} active; {len(c['urgent_open'])} active case(s) are High or Critical priority "
                 f"and {len(c['overdue_remediation'])} remediation item(s) are overdue.")
    figures = [("Targets assessed", str(s["targets_assessed"])), ("Evidence items", str(e["total"])), ("Network imports", str(n["imports"])),
               ("Active cases", str(c["active"])), ("Overdue actions", str(len(c["overdue_remediation"])))]
    return {"paragraphs": lines, "figures": figures}


def audit_summary(report: dict) -> dict:
    p = report["period"]
    lines = [f"This report lists audit events from {p['start']} to {p['end']} ({p['action_filter'].lower()}).",
             f"{_plural(report['total_events'], 'event')} {'was' if report['total_events'] == 1 else 'were'} recorded in the period."]
    if report.get("summary"):
        top = list(report["summary"].items())[:3]
        lines.append("Most frequent: " + ", ".join(f"{k} ({v})" for k, v in top) + ".")
    if report.get("truncated"):
        lines.append("The list of events is truncated; the totals above are complete.")
    return {"paragraphs": lines, "figures": [("Events", str(report["total_events"])), ("Event types", str(len(report.get("summary", {}))))]}


def build(kind: str, report: dict) -> dict:
    return {"case": case_summary, "posture": posture_summary, "audit": audit_summary}[kind](report)
