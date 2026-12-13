"""Global search across Snake Eyes records.

Every group applies the same visibility rules as the module it searches, so search never reveals more than the
user could already open: audit-log reports need audit access, and a module the user's role may not open is skipped.
Only the ORM is used (no raw SQL); the query is length-limited and matched with case-insensitive "contains".
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from django.db.models import Q
from django.urls import reverse

from cases.models import InvestigationCase
from core.navigation import module_allowed
from forensics.models import CustodyEvent, EvidenceItem, EvidenceNote
from network_analysis.models import NetworkFinding, NetworkImport, NmapHost
from reports.models import GeneratedReport
from scanner.models import Finding, Scan
from threats.models import Threat

MIN_LENGTH = 2
MAX_LENGTH = 100
PER_GROUP = 8


@dataclass
class Hit:
    title: str
    subtitle: str
    url: str
    badge: str = ""


@dataclass
class Group:
    key: str
    label: str
    icon: str
    hits: list = field(default_factory=list)
    total: int = 0
    more_url: str = ""


def clean_query(raw: str) -> str:
    return " ".join((raw or "").split())[:MAX_LENGTH]


def _group(key, label, icon, qs, build, more_url=""):
    total = qs.count()
    return Group(key, label, icon, [build(obj) for obj in qs[:PER_GROUP]], total, more_url)


def _cases(q, user):
    cond = Q(title__icontains=q) | Q(description__icontains=q) | Q(resolution__icontains=q) | Q(case_findings__title__icontains=q) | Q(notes__body__icontains=q)
    pk = InvestigationCase.pk_from_case_id(q)
    if pk is not None:
        cond |= Q(pk=pk)
    qs = InvestigationCase.objects.filter(cond).distinct().select_related("assigned_to").order_by("-updated_at")
    return _group("cases", "Investigation cases", "cases", qs,
                  lambda c: Hit(f"{c.case_id}  {c.title}", f"{c.get_status_display()}, {c.get_priority_display()} priority, {c.assigned_to.username if c.assigned_to else 'unassigned'}",
                                reverse("cases:detail", args=[c.pk]), c.get_status_display()),
                  reverse("cases:list") + f"?q={q}")


def _scans(q, user):
    cond = Q(host__icontains=q) | Q(requested_url__icontains=q) | Q(final_url__icontains=q) | Q(findings__title__icontains=q) | Q(findings__check_id__icontains=q)
    if q.isdigit():
        cond |= Q(pk=int(q))
    qs = Scan.objects.filter(cond).distinct().order_by("-created_at")
    return _group("scans", "Vulnerability scans", "scanner", qs,
                  lambda s: Hit(f"Scan #{s.pk}  {s.host}", f"{s.get_status_display()}, {s.created_at:%Y-%m-%d %H:%M} UTC", reverse("scanner:scan_detail", args=[s.pk]), s.get_status_display()))


def _evidence_vault(q, user):
    cond = (Q(original_filename__icontains=q) | Q(description__icontains=q) | Q(case_reference__icontains=q) | Q(uploaded_by_label__icontains=q)
            | Q(sha256__startswith=q.lower()) | Q(md5__startswith=q.lower()))
    evidence_pk = _evidence_pk(q)
    if evidence_pk is not None:
        cond |= Q(pk=evidence_pk)
    qs = EvidenceItem.objects.filter(cond).order_by("-uploaded_at")
    return _group("vault", "Evidence vault", "vault", qs,
                  lambda e: Hit(f"{e.evidence_id}  {e.original_filename}", f"{e.detected_label}, {e.get_integrity_status_display()}", reverse("forensics:item_detail", args=[e.pk]),
                                e.get_integrity_status_display()),
                  reverse("forensics:vault") + f"?q={q}")


def _evidence_pk(q: str):
    import re
    m = re.fullmatch(r"EV-\d{4}-(\d{1,9})", q.strip().upper())
    return int(m.group(1)) if m else None


def _forensics(q, user):
    """Analysis records: notes, chain-of-custody entries and detected file types."""
    ids = set(EvidenceNote.objects.filter(body__icontains=q).values_list("evidence_id", flat=True)[:200])
    ids |= set(CustodyEvent.objects.filter(detail__icontains=q).values_list("evidence_id", flat=True)[:200])
    cond = Q(pk__in=ids) | Q(detected_label__icontains=q) | Q(detected_mime__icontains=q) | Q(mismatch_detail__icontains=q) | Q(source_note__icontains=q)
    qs = EvidenceItem.objects.filter(cond).order_by("-uploaded_at")
    return _group("forensics", "Digital forensics records", "forensics", qs,
                  lambda e: Hit(f"{e.evidence_id}  {e.original_filename}", f"{e.detected_label}; risk {e.risk_level}" + ("; extension mismatch" if e.extension_mismatch else ""),
                                reverse("forensics:item_detail", args=[e.pk]), "mismatch" if e.extension_mismatch else ""))


def _network(q, user):
    ids = set(NmapHost.objects.filter(Q(address__icontains=q) | Q(hostname__icontains=q) | Q(os_name__icontains=q)).values_list("network_import_id", flat=True)[:200])
    ids |= set(NetworkFinding.objects.filter(Q(title__icontains=q) | Q(subject__icontains=q) | Q(host__icontains=q)).values_list("network_import_id", flat=True)[:200])
    cond = Q(pk__in=ids) | Q(original_filename__icontains=q) | Q(case_reference__icontains=q) | Q(sha256__startswith=q.lower())
    m = re.fullmatch(r"NA-(\d{1,9})", q.strip(), re.IGNORECASE)
    if m:
        cond |= Q(pk=int(m.group(1)))
    qs = NetworkImport.objects.filter(cond).order_by("-created_at")
    return _group("network", "Network analysis", "network", qs,
                  lambda n: Hit(f"{n.import_id}  {n.original_filename}", f"{n.get_kind_display()}, {n.created_at:%Y-%m-%d} UTC", reverse("network_analysis:import_detail", args=[n.pk]), n.get_kind_display()),
                  reverse("network_analysis:home") + f"?q={q}")


def _threats(q, user):
    cond = Q(title__icontains=q) | Q(description__icontains=q) | Q(source__icontains=q) | Q(assets__name__icontains=q)
    pk = Threat.pk_from_threat_id(q)
    if pk is not None:
        cond |= Q(pk=pk)
    qs = Threat.objects.filter(cond).distinct().order_by("-updated_at")
    return _group("threats", "Threat intelligence", "threat", qs,
                  lambda t: Hit(f"{t.threat_id}  {t.title}", f"{t.get_severity_display()} {t.get_category_display()}, {t.get_status_display()}", reverse("threats:detail", args=[t.pk]), t.get_severity_display()),
                  reverse("threats:list") + f"?q={q}")


def _reports(q, user):
    cond = Q(title__icontains=q) | Q(created_by_label__icontains=q) | Q(case__title__icontains=q)
    import re
    m = re.fullmatch(r"RP-\d{4}-(\d{1,9})", q.strip().upper())
    if m:
        cond |= Q(pk=int(m.group(1)))
    case_pk = InvestigationCase.pk_from_case_id(q)
    if case_pk is not None:
        cond |= Q(case_id=case_pk)
    qs = GeneratedReport.objects.filter(cond)
    if not user.can_view_audit:
        qs = qs.exclude(kind=GeneratedReport.Kind.AUDIT)  # same rule as the Reports module
    qs = qs.order_by("-created_at")
    return _group("reports", "Reports", "reports", qs,
                  lambda r: Hit(f"{r.report_id}  {r.title}", f"{r.get_kind_display()}, {r.created_at:%Y-%m-%d %H:%M} UTC by {r.created_by_label}", reverse("reports:view", args=[r.pk]), r.get_kind_display()),
                  "")


# (module slug for the role check, function)
SOURCES = [("cases", _cases), ("scanner", _scans), ("evidence-vault", _evidence_vault), ("forensics", _forensics),
           ("network", _network), ("threat-intel", _threats), ("reports", _reports)]


def search(user, raw_query: str) -> dict:
    q = clean_query(raw_query)
    if len(q) < MIN_LENGTH:
        return {"query": q, "groups": [], "total": 0, "too_short": bool(q), "searched": False}
    groups = [fn(q, user) for slug, fn in SOURCES if module_allowed(slug, user)]
    return {"query": q, "groups": groups, "total": sum(g.total for g in groups), "too_short": False, "searched": True}
