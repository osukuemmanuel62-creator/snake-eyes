from __future__ import annotations

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Count, Q
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect
from django.template.loader import render_to_string
from django.views.decorators.http import require_GET
from django.views.generic import DetailView, FormView, TemplateView

from audit import services as audit
from audit.models import AuditAction
from core.pagination import pagination_context
from forensics import services as forensic_services

from . import exports, services
from .forms import ImportForm
from .models import NetworkImport, NmapHost
from .rules import SEVERITY_NAMES, rule_catalog


def _limit_text() -> str:
    return forensic_services.format_limit(settings.NETWORK_MAX_IMPORT_BYTES)


class HomeView(LoginRequiredMixin, FormView):
    """List of imports plus the import form. Everyone can browse; only writers can import."""

    template_name = "network_analysis/home.html"
    form_class = ImportForm

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        imports = NetworkImport.objects.select_related("evidence").annotate(n_findings=Count("findings"))
        kind = self.request.GET.get("kind", "")
        if kind in NetworkImport.Kind.values:
            imports = imports.filter(kind=kind)
        q = self.request.GET.get("q", "").strip()[:100]
        if q:
            imports = imports.filter(Q(original_filename__icontains=q) | Q(case_reference__icontains=q) | Q(sha256__startswith=q.lower()))
        page = Paginator(imports, 15).get_page(self.request.GET.get("page"))
        ctx.update(imports=page, page_obj=page, q=q, selected_kind=kind, kinds=NetworkImport.Kind.choices, limit=_limit_text(),
                   max_packets=settings.NETWORK_PCAP_MAX_PACKETS)
        ctx.update(pagination_context(self.request, page))
        return ctx

    def post(self, request, *args, **kwargs):
        if request.user.is_authenticated and not request.user.can_write:
            raise PermissionDenied
        if getattr(request, "upload_too_large", False):
            form = self.get_form()
            form.is_valid()
            form.add_error(None, f"The file is too large (the import limit is {_limit_text()}) and was not read.")
            return self.form_invalid(form)
        return super().post(request, *args, **kwargs)

    def form_valid(self, form):
        data = form.cleaned_data
        try:
            if data.get("evidence"):
                imp = services.import_from_evidence(self.request.user, data["evidence"], case_reference=data["case_reference"], request=self.request)
            else:
                imp = services.import_upload(self.request.user, data["file"], case_reference=data["case_reference"], request=self.request)
        except services.ImportRejected as exc:
            form.add_error(None, str(exc))
            return self.form_invalid(form)
        messages.success(self.request, f"{imp.import_id} analysed. The file was parsed with safe limits and was not executed.")
        return redirect("network_analysis:import_detail", pk=imp.pk)


class ImportDetailView(LoginRequiredMixin, DetailView):
    model = NetworkImport
    context_object_name = "imp"

    def get_queryset(self):
        return NetworkImport.objects.select_related("evidence", "imported_by")

    def get_template_names(self):
        return ["network_analysis/import_nmap.html" if self.object.kind == NetworkImport.Kind.NMAP else "network_analysis/import_pcap.html"]

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        imp, req = self.object, self.request
        findings = list(imp.findings.all())
        counts = {name: 0 for name in reversed(list(SEVERITY_NAMES.values()))}
        for f in findings:
            counts[SEVERITY_NAMES[f.severity]] += 1
        q = req.GET.get("q", "").strip()[:100]
        ctx.update(findings=findings, counts=counts, q=q)
        ctx["linked_cases"] = imp.cases.all()

        if imp.kind == NetworkImport.Kind.NMAP:
            hosts = imp.hosts.all()
            if q:
                cond = (Q(address__icontains=q) | Q(hostname__icontains=q) | Q(os_name__icontains=q) | Q(vendor__icontains=q)
                        | Q(ports__service__icontains=q) | Q(ports__product__icontains=q) | Q(ports__version__icontains=q))
                if q.isdigit() and int(q) <= 65535:
                    cond |= Q(ports__port=int(q))
                hosts = hosts.filter(cond).distinct()
            state = req.GET.get("state", "")
            if state in ("up", "down"):
                hosts = hosts.filter(state=state)
            risk = req.GET.get("risk", "")
            if risk.isdigit() and 0 <= int(risk) <= 4:
                hosts = hosts.filter(top_severity__gte=int(risk))
            page = Paginator(hosts, 25).get_page(req.GET.get("page"))
            ctx.update(hosts=page, page_obj=page, selected_state=state, selected_risk=risk, severity_names=list(SEVERITY_NAMES.items()))
            ctx.update(pagination_context(req, page))
        else:
            convs = imp.conversations.all()
            if q:
                if q.isdigit():  # a bare number is a port, not a fragment of an address
                    cond = Q(a_port=int(q)) | Q(b_port=int(q)) if int(q) <= 65535 else Q(pk__in=[])
                else:
                    cond = Q(a_ip__icontains=q) | Q(b_ip__icontains=q)
                convs = convs.filter(cond)
            proto = req.GET.get("proto", "")
            protos = [p["name"] for p in imp.summary.get("protocols", [])]
            if proto in protos:
                convs = convs.filter(proto=proto)
            page = Paginator(convs, 25).get_page(req.GET.get("page"))
            timeline = imp.summary.get("timeline", [])
            peak = max((b["packets"] for b in timeline), default=0)
            span = (imp.last_packet - imp.first_packet).total_seconds() if imp.first_packet and imp.last_packet else 0
            ctx.update(conversations=page, page_obj=page, selected_proto=proto, protos=protos, duration=span,
                       timeline=[{**b, "pct": max(3, b["packets"] * 100 // peak) if peak else 3} for b in timeline])
            ctx.update(pagination_context(req, page))
        return ctx


class HostDetailView(LoginRequiredMixin, DetailView):
    model = NmapHost
    template_name = "network_analysis/host_detail.html"
    context_object_name = "host"

    def get_queryset(self):
        return NmapHost.objects.select_related("network_import").prefetch_related("ports")

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        host = self.object
        by_subject: dict[str, list] = {}
        for f in host.network_import.findings.filter(host=host.address):
            by_subject.setdefault(f.subject, []).append(f)
        rows = [{"port": p, "findings": by_subject.get(f"{host.address}:{p.port}/{p.protocol}", [])} for p in host.ports.all()]
        ctx.update(rows=rows, host_findings=by_subject.get(host.address, []))
        return ctx


class RulesView(LoginRequiredMixin, TemplateView):
    template_name = "network_analysis/rules.html"

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["rules"] = rule_catalog()
        return ctx


# ---- exports -------------------------------------------------------------------------
def _attachment(body: str, content_type: str, filename: str) -> HttpResponse:
    response = HttpResponse(body, content_type=content_type)
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    response["Cache-Control"] = "no-store"
    return response


def _log(request, imp: NetworkImport, fmt: str) -> None:
    audit.record(AuditAction.NETWORK_EXPORTED, request=request, target=imp.import_id, detail=fmt)


@login_required
@require_GET
def export_json(request, pk):
    imp = get_object_or_404(NetworkImport.objects.select_related("evidence"), pk=pk)
    _log(request, imp, "json")
    return _attachment(exports.summary_json(imp), "application/json; charset=utf-8", f"snakeeyes-{imp.import_id}.json")


@login_required
@require_GET
def export_csv(request, pk):
    imp = get_object_or_404(NetworkImport, pk=pk)
    _log(request, imp, "csv")
    return _attachment(exports.table_csv(imp), "text/csv; charset=utf-8", f"snakeeyes-{imp.import_id}.csv")


@login_required
@require_GET
def export_html(request, pk):
    imp = get_object_or_404(NetworkImport.objects.select_related("evidence"), pk=pk)
    printable = request.GET.get("print") == "1"
    _log(request, imp, "print/pdf" if printable else "html")
    body = render_to_string("network_analysis/report.html", {"report": exports.build_summary(imp), "imp": imp, "printable": printable}, request=request)
    if printable:
        response = HttpResponse(body, content_type="text/html; charset=utf-8")
        response["Cache-Control"] = "no-store"
        return response
    return _attachment(body, "text/html; charset=utf-8", f"snakeeyes-{imp.import_id}.html")
