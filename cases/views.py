from __future__ import annotations

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.exceptions import PermissionDenied
from datetime import date, timedelta

from django.db.models import Case as SqlCase, Count, IntegerField, Q, Value, When
from django.db.models.functions import TruncDate
from django.utils import timezone
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.views.decorators.http import require_POST
from django.views.generic import DetailView, FormView, ListView

from accounts.models import User
from core.pagination import pagination_context
from forensics.models import EvidenceItem
from network_analysis.models import NetworkImport
from scanner.models import Scan

from . import history, services
from .forms import (AssignForm, CaseCreateForm, CaseDetailsForm, FindingForm, FindingStatusForm, LinkForm, NoteForm,
                    RemediationForm, RemediationStatusForm, StatusForm)
from .models import CaseEvent, CaseFinding, CaseRemediation, InvestigationCase

STATUS_RANK = SqlCase(
    When(status="open", then=Value(0)), When(status="in_progress", then=Value(1)),
    When(status="in_review", then=Value(2)), When(status="closed", then=Value(3)),
    output_field=IntegerField(),
)
SORTS = {"updated": "updated_at", "created": "created_at", "priority": "priority", "status": "status_rank", "title": "title", "id": "id"}


def _parse_date(value):
    try:
        return date.fromisoformat(value) if value else None
    except ValueError:
        return None


def _require_writer(request) -> None:
    if not request.user.can_write:
        raise PermissionDenied


def _flash_errors(request, form) -> None:
    for field, errors in form.errors.items():
        label = form.fields[field].label or field.replace("_", " ").capitalize() if field in form.fields else ""
        for error in errors:
            messages.error(request, f"{label + ': ' if label else ''}{error}")


class CaseListView(LoginRequiredMixin, ListView):
    template_name = "cases/list.html"
    context_object_name = "cases"
    paginate_by = 20

    def get_queryset(self):
        req = self.request
        qs = InvestigationCase.objects.select_related("assigned_to").annotate(status_rank=STATUS_RANK)
        q = req.GET.get("q", "").strip()[:100]
        if q:
            cond = Q(title__icontains=q) | Q(description__icontains=q)
            pk = InvestigationCase.pk_from_case_id(q)
            if pk is not None:
                cond |= Q(pk=pk)
            qs = qs.filter(cond)
        status = req.GET.get("status", "")
        if status == "active":
            qs = qs.exclude(status=InvestigationCase.Status.CLOSED)
        elif status in InvestigationCase.Status.values:
            qs = qs.filter(status=status)
        priority = req.GET.get("priority", "")
        if priority in ("1", "2", "3", "4"):
            qs = qs.filter(priority=int(priority))
        assignee = req.GET.get("assignee", "")
        if assignee == "me":
            qs = qs.filter(assigned_to=req.user)
        elif assignee == "none":
            qs = qs.filter(assigned_to__isnull=True)
        elif assignee.isdigit():
            qs = qs.filter(assigned_to_id=int(assignee))
        # Phase 6 filters (all optional; existing parameters behave exactly as before).
        created_from, created_to = _parse_date(req.GET.get("from")), _parse_date(req.GET.get("to"))
        if created_from:
            qs = qs.filter(created_at__date__gte=created_from)
        if created_to:
            qs = qs.filter(created_at__date__lte=created_to)
        links = req.GET.get("links", "")
        if links == "evidence":
            qs = qs.filter(evidence_items__isnull=False).distinct()
        elif links == "scans":
            qs = qs.filter(scans__isnull=False).distinct()
        elif links == "network":
            qs = qs.filter(network_imports__isnull=False).distinct()
        elif links == "reports":
            qs = qs.filter(reports__isnull=False).distinct()
        elif links == "threats":
            qs = qs.filter(threats__isnull=False).distinct()
        elif links == "none":
            qs = qs.filter(evidence_items__isnull=True, scans__isnull=True, network_imports__isnull=True, reports__isnull=True, threats__isnull=True)
        if req.GET.get("overdue") == "1":
            qs = qs.filter(remediations__status__in=["todo", "in_progress"], remediations__due_date__lt=timezone.now().date()).exclude(status="closed").distinct()
        sort = req.GET.get("sort", "updated")
        field = SORTS.get(sort, SORTS["updated"])
        descending = req.GET.get("dir", "desc") != "asc"
        return qs.order_by(("-" if descending else "") + field, "-id")

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        req = self.request
        counts = {row["status"]: row["n"] for row in InvestigationCase.objects.values("status").annotate(n=Count("id"))}
        ctx.update(
            q=req.GET.get("q", "").strip()[:100],
            selected_status=req.GET.get("status", ""), selected_priority=req.GET.get("priority", ""),
            selected_assignee=req.GET.get("assignee", ""),
            date_from=req.GET.get("from", "") if _parse_date(req.GET.get("from")) else "", date_to=req.GET.get("to", "") if _parse_date(req.GET.get("to")) else "",
            selected_links=req.GET.get("links", ""), overdue=req.GET.get("overdue") == "1",
            link_choices=[("evidence", "Has evidence"), ("scans", "Has scans"), ("network", "Has network imports"), ("reports", "Has reports"), ("threats", "Has threats"), ("none", "Nothing linked")],
            sort=req.GET.get("sort", "updated") if req.GET.get("sort") in SORTS else "updated",
            direction="asc" if req.GET.get("dir") == "asc" else "desc",
            statuses=InvestigationCase.Status.choices, priorities=InvestigationCase.Priority.choices,
            sorts=[("updated", "Last updated"), ("created", "Created"), ("priority", "Priority"), ("status", "Status"), ("title", "Title"), ("id", "Case ID")],
            assignees=services.assignable_users(),
            counts=counts, total=sum(counts.values()), active=sum(v for k, v in counts.items() if k != "closed"),
        )
        ctx.update(pagination_context(req, ctx["page_obj"]))
        return ctx


def _durations(events) -> list[dict]:
    """Time spent in each status, for display (derived from the timeline)."""
    totals = history.time_in_status(events, timezone.now())
    out = []
    for status, seconds in totals.items():
        days, rem = divmod(int(seconds), 86400)
        hours, rem = divmod(rem, 3600)
        text = (f"{days} d " if days else "") + (f"{hours} h " if hours or days else "") + f"{rem // 60} min"
        out.append({"label": history.STATUS_LABELS[status], "text": text})
    return out


class CaseTimelineView(LoginRequiredMixin, ListView):
    """One chronological feed of activity across every case, newest first. Read-only; everyone signed in may read."""

    template_name = "cases/timeline.html"
    context_object_name = "events"
    paginate_by = 30

    def get_queryset(self):
        req = self.request
        qs = CaseEvent.objects.select_related("case")
        q = req.GET.get("q", "").strip()[:100]
        if q:
            cond = Q(detail__icontains=q) | Q(case__title__icontains=q) | Q(actor_label__icontains=q)
            pk = InvestigationCase.pk_from_case_id(q)
            if pk is not None:
                cond |= Q(case_id=pk)
            qs = qs.filter(cond)
        if req.GET.get("kind", "") in CaseEvent.Kind.values:
            qs = qs.filter(kind=req.GET["kind"])
        case = req.GET.get("case", "")
        if case.isdigit():
            qs = qs.filter(case_id=int(case))
        elif case:
            pk = InvestigationCase.pk_from_case_id(case)
            qs = qs.filter(case_id=pk) if pk is not None else qs.none()
        actor = req.GET.get("actor", "").strip()[:150]
        if actor:
            qs = qs.filter(actor_label__iexact=actor)
        if req.GET.get("priority", "") in ("1", "2", "3", "4"):
            qs = qs.filter(case__priority=int(req.GET["priority"]))
        start, end = _parse_date(req.GET.get("from")), _parse_date(req.GET.get("to"))
        if start:
            qs = qs.filter(timestamp__date__gte=start)
        if end:
            qs = qs.filter(timestamp__date__lte=end)
        return qs.order_by("-timestamp", "-id")

    def get_context_data(self, **kwargs):
        from core import charts

        ctx = super().get_context_data(**kwargs)
        req = self.request
        since = timezone.now() - timedelta(days=29)
        by_day = {r["d"]: r["n"] for r in CaseEvent.objects.filter(timestamp__gte=since).annotate(d=TruncDate("timestamp")).values("d").annotate(n=Count("id"))}
        days = [(since + timedelta(days=i)).date() for i in range(30)]
        by_actor = list(CaseEvent.objects.filter(timestamp__gte=since).values("actor_label").annotate(n=Count("id")).order_by("-n")[:8])
        ctx.update(
            q=req.GET.get("q", "").strip()[:100], selected_kind=req.GET.get("kind", ""), selected_case=req.GET.get("case", ""),
            selected_actor=req.GET.get("actor", ""), selected_priority=req.GET.get("priority", ""),
            date_from=req.GET.get("from", "") if _parse_date(req.GET.get("from")) else "", date_to=req.GET.get("to", "") if _parse_date(req.GET.get("to")) else "",
            kinds=CaseEvent.Kind.choices, priorities=InvestigationCase.Priority.choices,
            actors=CaseEvent.objects.exclude(actor_label="").values_list("actor_label", flat=True).distinct().order_by("actor_label")[:100],
            activity_chart=charts.spec("line", [d.strftime("%d %b") for d in days], [{"name": "Case events", "values": [by_day.get(d, 0) for d in days], "color": "var(--cyan)"}],
                                       title="Case activity, last 30 days", unit="events", empty="No case activity in the last 30 days"),
            actor_chart=charts.spec("hbar", [a["actor_label"] or "system" for a in by_actor], [{"name": "Events", "values": [a["n"] for a in by_actor], "color": "var(--cyan)"}],
                                    title="Investigator activity, last 30 days", unit="events", empty="No investigator activity yet"),
        )
        ctx.update(pagination_context(req, ctx["page_obj"]))
        return ctx


class CaseCreateView(LoginRequiredMixin, FormView):
    template_name = "cases/form.html"
    form_class = CaseCreateForm

    def dispatch(self, request, *args, **kwargs):
        if request.user.is_authenticated and not request.user.can_write:
            raise PermissionDenied
        return super().dispatch(request, *args, **kwargs)

    def form_valid(self, form):
        d = form.cleaned_data
        case = services.create_case(self.request.user, title=d["title"], description=d["description"], priority=d["priority"],
                                    assigned_to=d["assigned_to"], request=self.request)
        messages.success(self.request, f"{case.case_id} was created.")
        return redirect("cases:detail", pk=case.pk)


class CaseDetailView(LoginRequiredMixin, DetailView):
    template_name = "cases/detail.html"
    model = InvestigationCase
    context_object_name = "case"

    def get_queryset(self):
        return InvestigationCase.objects.select_related("assigned_to", "created_by")

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        case, user = self.object, self.request.user
        related = services.related_findings(case)
        all_events = list(case.events.all())
        editable = user.can_write and not case.is_closed
        ctx.update(
            events=case.events.all(), notes=case.notes.all(),
            case_findings=case.case_findings.all(), remediations=case.remediations.select_related("owner", "finding"),
            scans=case.scans.annotate(n_findings=Count("findings")), evidence_items=case.evidence_items.all(),
            network_imports=case.network_imports.annotate(n_findings=Count("findings")),
            related=related, editable=editable,
            status_history=history.status_history(all_events), priority_history=history.priority_history(all_events),
            assignment_history=history.assignment_history(all_events), investigator_activity=history.activity_by_actor(all_events),
            case_threats=case.threats.all(), case_reports=case.reports.all()[:20],
            in_status=_durations(all_events),
            finding_statuses=CaseFinding.Status.choices, remediation_statuses=CaseRemediation.Status.choices,
        )
        if user.can_write:
            ctx.update(
                status_form=StatusForm(initial={"status": case.status}),
                assign_form=AssignForm(initial={"assignee": case.assigned_to_id}),
                details_form=CaseDetailsForm(initial={"title": case.title, "description": case.description, "priority": case.priority}),
            )
        if editable:
            ctx.update(
                note_form=NoteForm(), finding_form=FindingForm(), remediation_form=RemediationForm(case=case),
                link_forms=[("scan", "Scan", LinkForm(kind="scan", case=case)), ("evidence", "Evidence item", LinkForm(kind="evidence", case=case)),
                            ("network", "Network import", LinkForm(kind="network", case=case))],
            )
        return ctx


# ---- POST actions ----------------------------------------------------------------------
def _case_for_write(request, pk) -> InvestigationCase:
    _require_writer(request)
    return get_object_or_404(InvestigationCase, pk=pk)


def _done(request, case, ok_message: str | None = None):
    if ok_message:
        messages.success(request, ok_message)
    return redirect(reverse("cases:detail", args=[case.pk]))


def _run(request, case, func, ok_message: str):
    try:
        changed = func()
    except services.CaseError as exc:
        messages.error(request, str(exc))
        return _done(request, case)
    return _done(request, case, ok_message if changed is not False else "No changes to save.")


@login_required
@require_POST
def case_details(request, pk):
    case = _case_for_write(request, pk)
    form = CaseDetailsForm(request.POST)
    if not form.is_valid():
        _flash_errors(request, form)
        return _done(request, case)
    d = form.cleaned_data
    return _run(request, case, lambda: services.update_details(case, request.user, title=d["title"], description=d["description"],
                                                                 priority=d["priority"], request=request), "Details updated.")


@login_required
@require_POST
def case_status(request, pk):
    case = _case_for_write(request, pk)
    form = StatusForm(request.POST)
    if not form.is_valid():
        _flash_errors(request, form)
        return _done(request, case)
    d = form.cleaned_data
    return _run(request, case, lambda: services.change_status(case, request.user, d["status"], d["resolution"], request),
                f"Status changed to {InvestigationCase.Status(d['status']).label}.")


@login_required
@require_POST
def case_assign(request, pk):
    case = _case_for_write(request, pk)
    form = AssignForm(request.POST)
    if not form.is_valid():
        _flash_errors(request, form)
        return _done(request, case)
    return _run(request, case, lambda: services.assign(case, request.user, form.cleaned_data["assignee"], request), "Assignment updated.")


@login_required
@require_POST
def case_note(request, pk):
    case = _case_for_write(request, pk)
    form = NoteForm(request.POST)
    if not form.is_valid():
        _flash_errors(request, form)
        return _done(request, case)
    return _run(request, case, lambda: services.add_note(case, request.user, form.cleaned_data["body"], request), "Note added.")


@login_required
@require_POST
def case_finding_add(request, pk):
    case = _case_for_write(request, pk)
    form = FindingForm(request.POST)
    if not form.is_valid():
        _flash_errors(request, form)
        return _done(request, case)
    d = form.cleaned_data
    return _run(request, case, lambda: services.add_finding(case, request.user, title=d["title"], severity=d["severity"],
                                                             description=d["description"], request=request), "Finding recorded.")


@login_required
@require_POST
def case_finding_update(request, pk, finding_pk):
    case = _case_for_write(request, pk)
    finding = get_object_or_404(CaseFinding, pk=finding_pk, case=case)
    form = FindingStatusForm(request.POST)
    if not form.is_valid():
        _flash_errors(request, form)
        return _done(request, case)
    return _run(request, case, lambda: services.update_finding_status(case, request.user, finding, form.cleaned_data["status"], request), "Finding updated.")


@login_required
@require_POST
def case_remediation_add(request, pk):
    case = _case_for_write(request, pk)
    form = RemediationForm(request.POST, case=case)
    if not form.is_valid():
        _flash_errors(request, form)
        return _done(request, case)
    d = form.cleaned_data
    return _run(request, case, lambda: services.add_remediation(case, request.user, title=d["title"], details=d["details"], finding=d["finding"],
                                                                 owner=d["owner"], due_date=d["due_date"], request=request), "Remediation recommendation added.")


@login_required
@require_POST
def case_remediation_update(request, pk, item_pk):
    case = _case_for_write(request, pk)
    item = get_object_or_404(CaseRemediation, pk=item_pk, case=case)
    form = RemediationStatusForm(request.POST)
    if not form.is_valid():
        _flash_errors(request, form)
        return _done(request, case)
    return _run(request, case, lambda: services.update_remediation_status(case, request.user, item, form.cleaned_data["status"], request), "Remediation updated.")


def _kind(kind: str) -> str:
    if kind not in services.LINK_KINDS:
        raise Http404
    return kind


@login_required
@require_POST
def case_link(request, pk, kind):
    case = _case_for_write(request, pk)
    kind = _kind(kind)
    form = LinkForm(request.POST, kind=kind, case=case)
    if not form.is_valid():
        _flash_errors(request, form)
        return _done(request, case)
    return _run(request, case, lambda: services.link_item(case, request.user, kind, form.cleaned_data["item"], request), "Item linked.")


@login_required
@require_POST
def case_unlink(request, pk, kind, item_pk):
    case = _case_for_write(request, pk)
    kind = _kind(kind)
    model = {"scan": Scan, "evidence": EvidenceItem, "network": NetworkImport}[kind]
    obj = get_object_or_404(model, pk=item_pk)
    return _run(request, case, lambda: services.unlink_item(case, request.user, kind, obj, request), "Item unlinked.")
