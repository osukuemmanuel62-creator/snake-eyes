
from __future__ import annotations

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.exceptions import PermissionDenied
from django.db.models import Count, Q
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect
from django.template.loader import render_to_string
from django.urls import reverse, reverse_lazy
from django.views.decorators.http import require_GET
from django.views.generic import CreateView, DetailView, FormView, ListView, TemplateView, UpdateView

from accounts.permissions import AdminRequiredMixin
from audit import services as audit
from audit.models import AuditAction
from core.pagination import pagination_context

from . import services
from .checks import NOT_TESTED, catalog
from .compare import compare_scans
from .forms import AuthorizedTargetForm, ScanForm
from .models import AuthorizedTarget, Scan
from .reports import build_report, report_json


class ScanNewView(LoginRequiredMixin, FormView):
    """Start a scan. Everyone can open the page; only admins and investigators can submit."""

    template_name = "scanner/scan_new.html"
    form_class = ScanForm

    def get_initial(self):
        return {"url": self.request.GET.get("url", "")[:2048]}

    def post(self, request, *args, **kwargs):
        if request.user.is_authenticated and not request.user.can_write:
            raise PermissionDenied
        return super().post(request, *args, **kwargs)

    def form_valid(self, form):
        try:
            scan = services.run_authorized_scan(self.request.user, form.cleaned_data["url"], self.request)
        except services.ScanRejected as exc:
            form.add_error("url", str(exc))
            return self.form_invalid(form)
        if scan.status == Scan.Status.FAILED:
            messages.error(self.request, f"The scan could not be completed: {scan.error_message}")
        else:
            messages.success(self.request, "Scan completed.")
        return redirect("scanner:scan_detail", pk=scan.pk)


class ScanHistoryView(LoginRequiredMixin, ListView):
    template_name = "scanner/history.html"
    context_object_name = "scans"
    paginate_by = 20

    def get_queryset(self):
        qs = Scan.objects.select_related("requested_by").annotate(
            n_total=Count("findings"),
            n_critical=Count("findings", filter=Q(findings__severity=4)),
            n_high=Count("findings", filter=Q(findings__severity=3)),
            n_medium=Count("findings", filter=Q(findings__severity=2)),
            n_low=Count("findings", filter=Q(findings__severity=1)),
            n_info=Count("findings", filter=Q(findings__severity=0)),
        )
        host = self.request.GET.get("host", "").strip()[:100]
        if host:
            qs = qs.filter(host__icontains=host)
        status = self.request.GET.get("status", "")
        if status in Scan.Status.values:
            qs = qs.filter(status=status)
        return qs

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        status = self.request.GET.get("status", "")
        ctx.update(
            host=self.request.GET.get("host", "").strip()[:100],
            selected_status=status if status in Scan.Status.values else "",
            statuses=Scan.Status.choices,
        )
        ctx.update(pagination_context(self.request, ctx["page_obj"]))
        return ctx


class ScanDetailView(LoginRequiredMixin, DetailView):
    template_name = "scanner/scan_detail.html"
    context_object_name = "scan"
    queryset = Scan.objects.select_related("requested_by", "target").prefetch_related("findings")

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        scan = self.object
        previous = (
            Scan.objects.filter(
                host=scan.host,
                status=Scan.Status.COMPLETED,
                id__lt=scan.pk,
            ).order_by("-id").first()
        )
        outcomes = {"pass": 0, "fail": 0, "skipped": 0}
        for check in scan.checks:
            outcomes[check["outcome"]] = outcomes.get(check["outcome"], 0) + 1

        ctx.update(
            findings=list(scan.findings.all()),
            counts=scan.severity_counts,
            previous=previous,
            check_outcomes=outcomes,
            not_tested=NOT_TESTED,
            linked_cases=scan.cases.all(),
        )
        return ctx


class ScanCompareView(LoginRequiredMixin, TemplateView):
    template_name = "scanner/compare.html"

    def get(self, request, *args, **kwargs):
        try:
            a, b = int(request.GET.get("a", "")), int(request.GET.get("b", ""))
        except ValueError:
            messages.error(request, "Choose two scans to compare.")
            return redirect("scanner:history")
        if a == b:
            messages.error(request, "Choose two different scans to compare.")
            return redirect("scanner:history")
        scans = list(
            Scan.objects.filter(
                pk__in=[a, b],
                status=Scan.Status.COMPLETED,
            ).prefetch_related("findings")
        )
        if len(scans) != 2:
            messages.error(request, "Both scans must exist and be completed.")
            return redirect("scanner:history")
        old, new = sorted(scans, key=lambda s: (s.created_at, s.pk))
        context = self.get_context_data(old=old, new=new, diff=compare_scans(old, new))
        return self.render_to_response(context)


# ---- Reports ------------------------------------------------------------
def _export(request, scan, fmt: str) -> None:
    audit.record(AuditAction.REPORT_EXPORTED, request=request, target=f"scan #{scan.pk}", detail=fmt)


def _no_store(response: HttpResponse) -> HttpResponse:
    response["Cache-Control"] = "no-store"
    return response


@login_required
@require_GET
def report_html(request, pk):
    scan = get_object_or_404(Scan.objects.prefetch_related("findings"), pk=pk)
    body = render_to_string(
        "scanner/report.html",
        {"report": build_report(scan), "scan": scan, "printable": False},
        request=request,
    )
    response = HttpResponse(body, content_type="text/html; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="snakeeyes-scan-{scan.pk}.html"'
    _export(request, scan, "html")
    return _no_store(response)


@login_required
@require_GET
def report_json_view(request, pk):
    scan = get_object_or_404(Scan.objects.prefetch_related("findings"), pk=pk)
    response = HttpResponse(report_json(scan), content_type="application/json; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="snakeeyes-scan-{scan.pk}.json"'
    _export(request, scan, "json")
    return _no_store(response)


@login_required
@require_GET
def report_print(request, pk):
    """Printable view. Use the browser's Print > Save as PDF to produce a PDF."""
    scan = get_object_or_404(Scan.objects.prefetch_related("findings"), pk=pk)
    body = render_to_string(
        "scanner/report.html",
        {"report": build_report(scan), "scan": scan, "printable": True},
        request=request,
    )
    _export(request, scan, "print/pdf")
    return _no_store(HttpResponse(body, content_type="text/html; charset=utf-8"))


# ---- Authorized targets ---------------------------------------------------
class TargetListView(LoginRequiredMixin, ListView):
    template_name = "scanner/target_list.html"
    context_object_name = "targets"
    model = AuthorizedTarget
    paginate_by = 25

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["lab_mode"] = settings.SCANNER_LAB_MODE
        ctx.update(pagination_context(self.request, ctx["page_obj"]))
        return ctx


class TargetCreateView(AdminRequiredMixin, CreateView):
    model = AuthorizedTarget
    form_class = AuthorizedTargetForm
    template_name = "scanner/target_form.html"
    success_url = reverse_lazy("scanner:target_list")

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx.update(
            heading="Add authorized target",
            submit_label="Add target",
            lab_mode=settings.SCANNER_LAB_MODE,
        )
        return ctx

    def form_valid(self, form):
        form.instance.created_by = self.request.user
        response = super().form_valid(form)
        audit.record(
            AuditAction.TARGET_CREATED,
            request=self.request,
            target=self.object.pattern,
            detail=f"lab={self.object.allow_lab}, port={self.object.port or 'default'}",
        )
        messages.success(self.request, f"{self.object.pattern} was added to the authorized targets.")
        return response


class TargetUpdateView(AdminRequiredMixin, UpdateView):
    model = AuthorizedTarget
    form_class = AuthorizedTargetForm
    template_name = "scanner/target_form.html"
    success_url = reverse_lazy("scanner:target_list")

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx.update(
            heading=f"Edit {self.object.pattern}",
            submit_label="Save changes",
            lab_mode=settings.SCANNER_LAB_MODE,
        )
        return ctx

    def form_valid(self, form):
        response = super().form_valid(form)
        audit.record(
            AuditAction.TARGET_UPDATED,
            request=self.request,
            target=self.object.pattern,
            detail="changed: " + (", ".join(form.changed_data) or "no fields"),
        )
        messages.success(self.request, f"{self.object.pattern} was updated.")
        return response
