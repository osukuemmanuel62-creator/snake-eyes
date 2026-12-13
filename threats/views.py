from __future__ import annotations

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.exceptions import PermissionDenied
from django.db.models import Count, Q
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.views.decorators.http import require_POST
from django.views.generic import DetailView, FormView, ListView

from cases.models import InvestigationCase
from core.pagination import pagination_context
from scanner.models import Severity

from . import services
from .forms import AssetForm, LinkCaseForm, NoteForm, OwnerForm, StatusForm, ThreatCreateForm, ThreatForm
from .models import Threat, ThreatAsset

SORTS = {"updated": "updated_at", "created": "created_at", "severity": "severity", "status": "status", "title": "title", "id": "id"}


def _require_writer(request) -> None:
    if not request.user.can_write:
        raise PermissionDenied


def _flash_errors(request, form) -> None:
    for field, errors in form.errors.items():
        label = (form.fields[field].label or field.replace("_", " ").capitalize()) if field in form.fields else ""
        for error in errors:
            messages.error(request, f"{label + ': ' if label else ''}{error}")


class ThreatListView(LoginRequiredMixin, ListView):
    """Everyone signed in can read; only administrators and investigators can change."""

    template_name = "threats/list.html"
    context_object_name = "threats"
    paginate_by = 20

    def paginate_queryset(self, queryset, page_size):
        """An out-of-range or non-numeric page shows the nearest valid page instead of an error."""
        paginator = self.get_paginator(queryset, page_size, orphans=self.get_paginate_orphans(), allow_empty_first_page=self.get_allow_empty())
        page = paginator.get_page(self.request.GET.get(self.page_kwarg))
        return paginator, page, page.object_list, page.has_other_pages()

    def get_queryset(self):
        req = self.request
        qs = Threat.objects.select_related("owner").annotate(n_assets=Count("assets", distinct=True), n_cases=Count("cases", distinct=True))
        q = req.GET.get("q", "").strip()[:100]
        if q:
            cond = Q(title__icontains=q) | Q(description__icontains=q) | Q(source__icontains=q) | Q(assets__name__icontains=q)
            pk = Threat.pk_from_threat_id(q)
            if pk is not None:
                cond |= Q(pk=pk)
            qs = qs.filter(cond).distinct()
        status = req.GET.get("status", "")
        if status == "active":
            qs = qs.exclude(status__in=[Threat.Status.CLOSED, Threat.Status.FALSE_POSITIVE])
        elif status in Threat.Status.values:
            qs = qs.filter(status=status)
        if req.GET.get("severity", "") in ("0", "1", "2", "3", "4"):
            qs = qs.filter(severity=int(req.GET["severity"]))
        if req.GET.get("category", "") in Threat.Category.values:
            qs = qs.filter(category=req.GET["category"])
        owner = req.GET.get("owner", "")
        if owner == "me":
            qs = qs.filter(owner=req.user)
        elif owner == "none":
            qs = qs.filter(owner__isnull=True)
        field = SORTS.get(req.GET.get("sort", "updated"), "updated_at")
        return qs.order_by(("-" if req.GET.get("dir", "desc") != "asc" else "") + field, "-id")

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        req = self.request
        counts = {r["status"]: r["n"] for r in Threat.objects.values("status").annotate(n=Count("id"))}
        active = sum(v for k, v in counts.items() if k not in ("closed", "false_positive"))
        ctx.update(
            q=req.GET.get("q", "").strip()[:100], selected_status=req.GET.get("status", ""), selected_severity=req.GET.get("severity", ""),
            selected_category=req.GET.get("category", ""), selected_owner=req.GET.get("owner", ""),
            statuses=Threat.Status.choices, severities=Severity.choices, categories=Threat.Category.choices,
            sort=req.GET.get("sort", "updated") if req.GET.get("sort") in SORTS else "updated", direction="asc" if req.GET.get("dir") == "asc" else "desc",
            sorts=[("updated", "Last updated"), ("created", "Recorded"), ("severity", "Severity"), ("status", "Status"), ("title", "Title")],
            counts=counts, total=sum(counts.values()), active=active,
            critical_active=Threat.objects.filter(severity=Severity.CRITICAL).exclude(status__in=["closed", "false_positive"]).count(),
        )
        ctx.update(pagination_context(req, ctx["page_obj"]))
        return ctx


class ThreatCreateView(LoginRequiredMixin, FormView):
    template_name = "threats/form.html"
    form_class = ThreatCreateForm

    def dispatch(self, request, *args, **kwargs):
        if request.user.is_authenticated and not request.user.can_write:
            raise PermissionDenied
        return super().dispatch(request, *args, **kwargs)

    def form_valid(self, form):
        d = form.cleaned_data
        try:
            threat = services.create_threat(self.request.user, title=d["title"], description=d["description"], category=d["category"], severity=d["severity"],
                                            source=d["source"], first_seen=d["first_seen"], owner=d["owner"], request=self.request)
        except services.ThreatError as exc:
            form.add_error(None, str(exc))
            return self.form_invalid(form)
        messages.success(self.request, f"{threat.threat_id} was recorded.")
        return redirect("threats:detail", pk=threat.pk)


class ThreatDetailView(LoginRequiredMixin, DetailView):
    template_name = "threats/detail.html"
    model = Threat
    context_object_name = "threat"

    def get_queryset(self):
        return Threat.objects.select_related("owner", "created_by")

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        threat, user = self.object, self.request.user
        ctx.update(updates=threat.updates.all(), notes=threat.notes.all(), assets=threat.assets.all(),
                   linked_cases=threat.cases.select_related("assigned_to"), editable=user.can_write and not threat.is_closed)
        if user.can_write:
            ctx.update(
                status_form=StatusForm(initial={"status": threat.status}), owner_form=OwnerForm(initial={"owner": threat.owner_id}),
                details_form=ThreatForm(initial={"title": threat.title, "description": threat.description, "category": threat.category,
                                                 "severity": threat.severity, "source": threat.source, "first_seen": threat.first_seen}),
            )
        if ctx["editable"]:
            ctx.update(note_form=NoteForm(), asset_form=AssetForm(),
                       link_form=LinkCaseForm())
            ctx["link_form"].fields["case"].queryset = InvestigationCase.objects.exclude(pk__in=threat.cases.values("pk"))
        return ctx


# ---- POST actions ---------------------------------------------------------------------
def _for_write(request, pk) -> Threat:
    _require_writer(request)
    return get_object_or_404(Threat, pk=pk)


def _done(request, threat, ok_message=None):
    if ok_message:
        messages.success(request, ok_message)
    return redirect(reverse("threats:detail", args=[threat.pk]))


def _run(request, threat, func, ok_message):
    try:
        changed = func()
    except services.ThreatError as exc:
        messages.error(request, str(exc))
        return _done(request, threat)
    return _done(request, threat, ok_message if changed is not False else "No changes to save.")


@login_required
@require_POST
def threat_details(request, pk):
    threat = _for_write(request, pk)
    form = ThreatForm(request.POST)
    if not form.is_valid():
        _flash_errors(request, form)
        return _done(request, threat)
    d = form.cleaned_data
    return _run(request, threat, lambda: services.update_details(threat, request.user, title=d["title"], description=d["description"], category=d["category"],
                                                                 severity=d["severity"], source=d["source"], first_seen=d["first_seen"], request=request), "Details updated.")


@login_required
@require_POST
def threat_status(request, pk):
    threat = _for_write(request, pk)
    form = StatusForm(request.POST)
    if not form.is_valid():
        _flash_errors(request, form)
        return _done(request, threat)
    return _run(request, threat, lambda: services.change_status(threat, request.user, form.cleaned_data["status"], request), "Status updated.")


@login_required
@require_POST
def threat_owner(request, pk):
    threat = _for_write(request, pk)
    form = OwnerForm(request.POST)
    if not form.is_valid():
        _flash_errors(request, form)
        return _done(request, threat)
    return _run(request, threat, lambda: services.assign_owner(threat, request.user, form.cleaned_data["owner"], request), "Owner updated.")


@login_required
@require_POST
def threat_note(request, pk):
    threat = _for_write(request, pk)
    form = NoteForm(request.POST)
    if not form.is_valid():
        _flash_errors(request, form)
        return _done(request, threat)
    return _run(request, threat, lambda: services.add_note(threat, request.user, form.cleaned_data["body"], request), "Note added.")


@login_required
@require_POST
def threat_asset_add(request, pk):
    threat = _for_write(request, pk)
    form = AssetForm(request.POST)
    if not form.is_valid():
        _flash_errors(request, form)
        return _done(request, threat)
    d = form.cleaned_data
    return _run(request, threat, lambda: services.add_asset(threat, request.user, name=d["name"], asset_type=d["asset_type"], impact=d["impact"], request=request),
                "Affected asset added.")


@login_required
@require_POST
def threat_asset_remove(request, pk, asset_pk):
    threat = _for_write(request, pk)
    asset = get_object_or_404(ThreatAsset, pk=asset_pk, threat=threat)
    return _run(request, threat, lambda: services.remove_asset(threat, request.user, asset, request), "Asset removed (the removal is kept in the history).")


@login_required
@require_POST
def threat_case_link(request, pk):
    threat = _for_write(request, pk)
    form = LinkCaseForm(request.POST)
    if not form.is_valid():
        _flash_errors(request, form)
        return _done(request, threat)
    return _run(request, threat, lambda: services.link_case(threat, request.user, form.cleaned_data["case"], request), "Case linked.")


@login_required
@require_POST
def threat_case_unlink(request, pk, case_pk):
    threat = _for_write(request, pk)
    case = get_object_or_404(InvestigationCase, pk=case_pk)
    return _run(request, threat, lambda: services.unlink_case(threat, request.user, case, request), "Case unlinked.")
