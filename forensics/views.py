from __future__ import annotations

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.exceptions import PermissionDenied
from django.db.models import Count, Q
from django.http import FileResponse, HttpResponse
from django.shortcuts import get_object_or_404, redirect
from django.template.loader import render_to_string
from django.views.decorators.http import require_GET, require_POST
from django.views.generic import DetailView, FormView, ListView

from audit import services as audit
from audit.models import AuditAction
from core.pagination import pagination_context

from . import exports, services
from .forms import DetailsForm, NoteForm, UploadForm
from .models import CustodyAction, EvidenceItem, IntegrityStatus
from .storage import StoredFileMissing
from .upload import upload_was_too_large


def _require_writer(request) -> None:
    if not request.user.can_write:
        raise PermissionDenied


def _limit_text() -> str:
    return services.format_limit(settings.EVIDENCE_MAX_UPLOAD_BYTES)


def filtered_items(request):
    """The vault queryset after applying the GET filters (also used by exports)."""
    qs = EvidenceItem.objects.all()
    q = request.GET.get("q", "").strip()[:100]
    if q:
        condition = Q(original_filename__icontains=q) | Q(case_reference__icontains=q) | Q(description__icontains=q)
        if all(c in "0123456789abcdefABCDEF" for c in q) and len(q) >= 6:
            condition |= Q(sha256__startswith=q.lower()) | Q(md5__startswith=q.lower())
        pk = EvidenceItem.pk_from_evidence_id(q)
        if pk is not None:
            condition |= Q(pk=pk)
        qs = qs.filter(condition)
    status = request.GET.get("status", "")
    if status in IntegrityStatus.values:
        qs = qs.filter(integrity_status=status)
    risk = request.GET.get("risk", "")
    if risk in ("none", "low", "medium", "high"):
        qs = qs.filter(risk_level=risk)
    if request.GET.get("mismatch") == "1":
        qs = qs.filter(extension_mismatch=True)
    return qs


# ---- Digital Forensics workspace (upload) -----------------------------------
class UploadView(LoginRequiredMixin, FormView):
    """Everyone can open the workspace; only admins and investigators can upload."""

    template_name = "forensics/upload.html"
    form_class = UploadForm

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx.update(
            max_mb=_limit_text(),
            recent=EvidenceItem.objects.all()[:6],
            attention=EvidenceItem.objects.filter(Q(risk_level__in=["medium", "high"]) | Q(integrity_status__in=["failed", "missing"]))[:5],
            total=EvidenceItem.objects.count(),
        )
        return ctx

    def post(self, request, *args, **kwargs):
        if request.user.is_authenticated and not request.user.can_write:
            raise PermissionDenied
        if upload_was_too_large(request):
            form = self.get_form()
            form.is_valid()
            form.errors.pop("file", None)
            form.add_error("file", f"The file is larger than the {_limit_text()} limit and was not stored.")
            return self.form_invalid(form)
        return super().post(request, *args, **kwargs)

    def form_valid(self, form):
        data = form.cleaned_data
        try:
            item = services.ingest_upload(
                self.request.user, data["file"],
                description=data["description"], source_note=data["source_note"],
                case_reference=data["case_reference"], request=self.request,
            )
        except services.EvidenceRejected as exc:
            form.add_error("file", str(exc))
            return self.form_invalid(form)
        messages.success(self.request, f"{item.evidence_id} stored and hashed. The original is preserved and was analysed on a working copy.")
        return redirect("forensics:item_detail", pk=item.pk)


# ---- Evidence Vault ----------------------------------------------------------
class VaultView(LoginRequiredMixin, ListView):
    template_name = "forensics/vault.html"
    context_object_name = "items"
    paginate_by = 20

    def get_queryset(self):
        return filtered_items(self.request)

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        counts = {row["integrity_status"]: row["n"] for row in EvidenceItem.objects.values("integrity_status").annotate(n=Count("id"))}
        params = self.request.GET.copy()
        params.pop("page", None)
        ctx.update(
            q=self.request.GET.get("q", "").strip()[:100],
            selected_status=self.request.GET.get("status", "") if self.request.GET.get("status", "") in IntegrityStatus.values else "",
            selected_risk=self.request.GET.get("risk", ""),
            mismatch_only=self.request.GET.get("mismatch") == "1",
            statuses=IntegrityStatus.choices,
            counts=counts,
            problem_count=counts.get("failed", 0) + counts.get("missing", 0),
            risks=["none", "low", "medium", "high"],
            total=sum(counts.values()),
            export_query=params.urlencode(),
        )
        ctx.update(pagination_context(self.request, ctx["page_obj"]))
        return ctx


class ItemDetailView(LoginRequiredMixin, DetailView):
    template_name = "forensics/item_detail.html"
    model = EvidenceItem
    context_object_name = "item"

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        item = self.object
        ok, bad, count = services.chain_status(item)
        ctx.update(
            events=item.custody_events.select_related("evidence"),
            notes=item.notes.all(),
            chain_ok=ok, chain_bad=bad, chain_count=count,
            note_form=kwargs.get("note_form") or NoteForm(),
            details_form=kwargs.get("details_form") or DetailsForm(initial={"description": item.description, "case_reference": item.case_reference}),
            metadata=[
                (key.replace("_", " ").capitalize(), ", ".join(map(str, value)) if isinstance(value, list) else value)
                for key, value in sorted(item.extra_metadata.items())
            ],
        )
        return ctx


@login_required
@require_POST
def item_download(request, pk):
    """Serve the original as an attachment. POST-only so that it is never triggered by a link prefetch."""
    _require_writer(request)
    item = get_object_or_404(EvidenceItem, pk=pk)
    try:
        handle = services.get_store().open_original(item.stored_name)
    except StoredFileMissing:
        messages.error(request, "The stored file could not be found. Run an integrity check.")
        return redirect("forensics:item_detail", pk=item.pk)
    services.record_download(item, request.user, request)
    response = FileResponse(handle, as_attachment=True, filename=item.download_name, content_type="application/octet-stream")
    response["X-Content-Type-Options"] = "nosniff"
    response["Content-Security-Policy"] = "default-src 'none'; sandbox"
    response["Cache-Control"] = "no-store"
    return response


@login_required
@require_POST
def item_verify(request, pk):
    _require_writer(request)
    item = get_object_or_404(EvidenceItem, pk=pk)
    result = services.verify_item(item, request.user, request)
    (messages.success if result.ok else messages.error)(request, f"{item.evidence_id}: {result.message}")
    return redirect("forensics:item_detail", pk=item.pk)


@login_required
@require_POST
def verify_all(request):
    _require_writer(request)
    summary = services.verify_all(request.user, request)
    text = f"Checked {summary['checked']} item(s): {summary['passed']} passed, {summary['failed']} failed."
    if summary["remaining"]:
        text += f" {summary['remaining']} more item(s) were not checked in this run; run it again."
    (messages.error if summary["failed"] else messages.success)(request, text)
    return redirect("forensics:vault")


@login_required
@require_POST
def item_note(request, pk):
    _require_writer(request)
    item = get_object_or_404(EvidenceItem, pk=pk)
    form = NoteForm(request.POST)
    if form.is_valid():
        services.add_note(item, request.user, form.cleaned_data["body"], request)
        messages.success(request, "Note added.")
        return redirect("forensics:item_detail", pk=item.pk)
    return _redisplay(request, item, note_form=form)


@login_required
@require_POST
def item_details(request, pk):
    _require_writer(request)
    item = get_object_or_404(EvidenceItem, pk=pk)
    form = DetailsForm(request.POST)
    if form.is_valid():
        changed = services.update_details(item, request.user, description=form.cleaned_data["description"],
                                          case_reference=form.cleaned_data["case_reference"], request=request)
        messages.success(request, "Details updated." if changed else "No changes to save.")
        return redirect("forensics:item_detail", pk=item.pk)
    return _redisplay(request, item, details_form=form)


def _redisplay(request, item, **forms):
    """Re-render the detail page with a bound (invalid) form."""
    view = ItemDetailView()
    view.setup(request, pk=item.pk)
    view.object = item
    context = view.get_context_data(**forms)
    response = view.render_to_response(context)
    response.status_code = 400
    return response


# ---- Exports -------------------------------------------------------------------
def _attachment(body: str, content_type: str, filename: str) -> HttpResponse:
    response = HttpResponse(body, content_type=content_type)
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    response["Cache-Control"] = "no-store"
    return response


def _log_export(request, target: str, detail: str) -> None:
    audit.record(AuditAction.EVIDENCE_EXPORTED, request=request, target=target, detail=detail)


@login_required
@require_GET
def export_inventory_csv(request):
    qs = filtered_items(request)
    _log_export(request, "inventory", f"csv, {qs.count()} item(s)")
    return _attachment(exports.inventory_csv(qs), "text/csv; charset=utf-8", "snakeeyes-evidence-inventory.csv")


@login_required
@require_GET
def export_inventory_json(request):
    qs = filtered_items(request)
    _log_export(request, "inventory", f"json, {qs.count()} item(s)")
    return _attachment(exports.inventory_json(qs), "application/json; charset=utf-8", "snakeeyes-evidence-inventory.json")


@login_required
@require_GET
def export_integrity_json(request):
    qs = filtered_items(request)
    _log_export(request, "integrity report", f"json, {qs.count()} item(s)")
    import json

    return _attachment(json.dumps(exports.integrity_report(qs), indent=2, ensure_ascii=False),
                       "application/json; charset=utf-8", "snakeeyes-integrity-report.json")


@login_required
@require_GET
def export_integrity_html(request):
    qs = filtered_items(request)
    _log_export(request, "integrity report", f"html, {qs.count()} item(s)")
    body = render_to_string("forensics/report_integrity.html", {"report": exports.integrity_report(qs), "printable": request.GET.get("print") == "1"}, request=request)
    if request.GET.get("print") == "1":
        response = HttpResponse(body, content_type="text/html; charset=utf-8")
        response["Cache-Control"] = "no-store"
        return response
    return _attachment(body, "text/html; charset=utf-8", "snakeeyes-integrity-report.html")


@login_required
@require_GET
def item_report_json(request, pk):
    import json

    item = get_object_or_404(EvidenceItem, pk=pk)
    _log_export(request, item.evidence_id, "item report json")
    return _attachment(json.dumps(exports.item_report(item), indent=2, ensure_ascii=False),
                       "application/json; charset=utf-8", f"snakeeyes-{item.evidence_id}.json")


@login_required
@require_GET
def item_report_html(request, pk):
    item = get_object_or_404(EvidenceItem, pk=pk)
    _log_export(request, item.evidence_id, "item report html")
    printable = request.GET.get("print") == "1"
    body = render_to_string("forensics/report_item.html", {"report": exports.item_report(item), "printable": printable}, request=request)
    if printable:
        response = HttpResponse(body, content_type="text/html; charset=utf-8")
        response["Cache-Control"] = "no-store"
        return response
    return _attachment(body, "text/html; charset=utf-8", f"snakeeyes-{item.evidence_id}.html")
