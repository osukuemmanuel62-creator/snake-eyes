from __future__ import annotations

import json
import logging

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect
from django.template.loader import render_to_string
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST
from django.views.generic import TemplateView

from audit import services as audit
from audit.models import AuditAction
from cases.models import InvestigationCase
from core.pagination import pagination_context

from . import services
from .forms import AuditReportForm, CaseSelectForm
from .models import GeneratedReport


def _require_writer(request) -> None:
    if not request.user.can_write:
        raise PermissionDenied


def _visible(user):
    qs = GeneratedReport.objects.all()
    return qs if user.can_view_audit else qs.exclude(kind=GeneratedReport.Kind.AUDIT)


def _can_open(user, report: GeneratedReport) -> bool:
    return report.kind != GeneratedReport.Kind.AUDIT or user.can_view_audit


class HomeView(LoginRequiredMixin, TemplateView):
    template_name = "reports/home.html"

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        req, user = self.request, self.request.user
        qs = _visible(user).select_related("case")
        kind = req.GET.get("kind", "")
        if kind in GeneratedReport.Kind.values:
            qs = qs.filter(kind=kind)
        case = req.GET.get("case", "")
        if case.isdigit():
            qs = qs.filter(case_id=int(case))
        page = Paginator(qs, 15).get_page(req.GET.get("page"))
        today = timezone.now().date()
        ctx.update(
            reports=page, page_obj=page, selected_kind=kind, selected_case=case,
            kinds=[(v, l) for v, l in GeneratedReport.Kind.choices if v != "audit" or user.can_view_audit],
            audit_form=kwargs.get("audit_form") or AuditReportForm(initial={"start": today.replace(day=1), "end": today}),
            case_form=CaseSelectForm(),
            can_audit=user.can_view_audit,
        )
        ctx.update(pagination_context(req, page))
        return ctx


def _flash(request, form) -> None:
    for errors in form.errors.values():
        for error in errors:
            messages.error(request, str(error))


def _created(request, report):
    messages.success(request, f"{report.report_id} generated. It is a fixed snapshot of the data at this moment.")
    return redirect("reports:view", pk=report.pk)


@login_required
@require_POST
def generate_case(request, pk):
    _require_writer(request)
    case = get_object_or_404(InvestigationCase, pk=pk)
    try:
        return _created(request, services.generate_case_report(case, request.user, request))
    except services.ReportError as exc:
        messages.error(request, str(exc))
        return redirect("cases:detail", pk=case.pk)


@login_required
@require_POST
def generate_case_from_form(request):
    _require_writer(request)
    form = CaseSelectForm(request.POST)
    if not form.is_valid():
        _flash(request, form)
        return redirect("reports:home")
    case = form.cleaned_data["case"]
    try:
        return _created(request, services.generate_case_report(case, request.user, request))
    except services.ReportError as exc:
        messages.error(request, str(exc))
        return redirect("reports:home")


@login_required
@require_POST
def generate_posture(request):
    _require_writer(request)
    try:
        return _created(request, services.generate_posture_report(request.user, request))
    except services.ReportError as exc:
        messages.error(request, str(exc))
        return redirect("reports:home")


@login_required
@require_POST
def generate_audit(request):
    _require_writer(request)
    if not request.user.can_view_audit:
        raise PermissionDenied
    form = AuditReportForm(request.POST)
    if not form.is_valid():
        _flash(request, form)
        return redirect("reports:home")
    d = form.cleaned_data
    try:
        return _created(request, services.generate_audit_report(request.user, d["start"], d["end"], d["action"], request))
    except services.ReportError as exc:
        messages.error(request, str(exc))
        return redirect("reports:home")


def _render(report: GeneratedReport, request, *, toolbar: bool) -> str:
    return render_to_string(f"reports/report_{report.kind}.html",
                            {"report": report.snapshot, "meta": report, "toolbar": toolbar, "intact": report.snapshot_intact}, request=request)


def _attachment(body: str, content_type: str, filename: str) -> HttpResponse:
    response = HttpResponse(body, content_type=content_type)
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    response["Cache-Control"] = "no-store"
    return response


@login_required
@require_GET
def report_view(request, pk):
    report = get_object_or_404(GeneratedReport.objects.select_related("case"), pk=pk)
    if not _can_open(request.user, report):
        raise PermissionDenied
    response = HttpResponse(_render(report, request, toolbar=True), content_type="text/html; charset=utf-8")
    response["Cache-Control"] = "no-store"
    return response


@login_required
@require_GET
def download_html(request, pk):
    report = get_object_or_404(GeneratedReport, pk=pk)
    if not _can_open(request.user, report):
        raise PermissionDenied
    audit.record(AuditAction.REPORT_DOWNLOADED, request=request, target=report.report_id, detail="html")
    return _attachment(_render(report, request, toolbar=False), "text/html; charset=utf-8", f"snakeeyes-{report.report_id}.html")


def pdf_bytes(report: GeneratedReport) -> bytes:
    from . import pdf

    data = report.snapshot
    return pdf.render_pdf(kind=report.kind, report=data, report_id=report.report_id, generated_at=report.created_at.isoformat(),
                          generated_by=report.created_by_label, sha256=report.sha256, intact=report.snapshot_intact)


@login_required
@require_GET
def download_pdf(request, pk):
    """Professional PDF of a stored report. Same access rule as the HTML and JSON downloads."""
    report = get_object_or_404(GeneratedReport, pk=pk)
    if not _can_open(request.user, report):
        raise PermissionDenied
    try:
        body = pdf_bytes(report)
    except Exception:  # noqa: BLE001 - never show internals; the HTML/JSON versions still work
        logging.getLogger("snakeeyes.reports").exception("PDF generation failed for %s", report.report_id)
        messages.error(request, "The PDF could not be created. The HTML and JSON versions are still available.")
        return redirect("reports:view", pk=report.pk)
    audit.record(AuditAction.REPORT_DOWNLOADED, request=request, target=report.report_id, detail="pdf")
    response = HttpResponse(body, content_type="application/pdf")
    response["Content-Disposition"] = f'attachment; filename="snakeeyes-{report.report_id}.pdf"'
    response["Cache-Control"] = "no-store"
    response["X-Content-Type-Options"] = "nosniff"
    return response


@login_required
@require_GET
def download_json(request, pk):
    report = get_object_or_404(GeneratedReport, pk=pk)
    if not _can_open(request.user, report):
        raise PermissionDenied
    audit.record(AuditAction.REPORT_DOWNLOADED, request=request, target=report.report_id, detail="json")
    document = {
        "report_id": report.report_id, "kind": report.kind, "generated_at": report.created_at.isoformat(),
        "generated_by": report.created_by_label, "sha256_of_data": report.sha256,
        "how_to_verify": "SHA-256 of the canonical JSON of the 'data' value (sorted keys, no spaces, ASCII). See scripts/verify_report.py.",
        "data": report.snapshot,
    }
    return _attachment(json.dumps(document, indent=2, ensure_ascii=False), "application/json; charset=utf-8", f"snakeeyes-{report.report_id}.json")
