from __future__ import annotations

from django.db.models import Q
from django.views.generic import ListView

from accounts.models import Role
from accounts.permissions import RoleRequiredMixin
from core.pagination import pagination_context

from datetime import timedelta

from django.db.models import Count
from django.db.models.functions import TruncDate
from django.utils import timezone
from django.views.generic import TemplateView

from core import charts

from . import activity
from .models import AuditAction, AuditEvent


class AuditListView(RoleRequiredMixin, ListView):
    """Read-only, filterable, paginated list of audit events."""

    allowed_roles = (Role.ADMIN, Role.INVESTIGATOR)
    template_name = "audit/audit_list.html"
    context_object_name = "events"
    paginate_by = 25

    def get_queryset(self):
        qs = AuditEvent.objects.select_related("actor")
        if not self.request.user.is_admin_role:
            qs = qs.exclude(action__startswith="backup.")  # backup activity is administrative information (admins only)
        action = self.request.GET.get("action", "")
        if action in AuditAction.values or (action in activity.LABELS and self.request.user.is_admin_role):
            qs = qs.filter(action=action)
        q = self.request.GET.get("q", "").strip()[:100]
        if q:
            qs = qs.filter(Q(actor_label__icontains=q) | Q(target__icontains=q) | Q(detail__icontains=q))
        return qs

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        selected = self.request.GET.get("action", "")
        extra = [(v, l) for v, l in activity.LABELS.items() if self.request.user.is_admin_role or not v.startswith("backup.")]
        ctx["actions"] = list(AuditAction.choices) + extra
        ctx["selected_action"] = selected if selected in dict(ctx["actions"]) else ""
        ctx["q"] = self.request.GET.get("q", "").strip()[:100]
        ctx.update(pagination_context(self.request, ctx["page_obj"]))
        return ctx


def _category_q(category: str):
    from django.db.models import Q

    prefixes = next((p for key, _l, p in activity.CATEGORIES if key == category), ())
    cond = Q(pk__in=[])
    for prefix in prefixes:
        cond |= Q(action__startswith=prefix)
    return cond


class ActivityView(RoleRequiredMixin, TemplateView):
    """System activity monitoring. Administrators only: it includes administrative changes, backups and sign-in
    patterns across all users. Read-only, built from the append-only audit log."""

    allowed_roles = (Role.ADMIN,)
    template_name = "audit/activity.html"
    WINDOWS = (1, 7, 30, 90)

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        req = self.request
        try:
            days = int(req.GET.get("days", 7))
        except ValueError:
            days = 7
        days = days if days in self.WINDOWS else 7
        since = timezone.now() - timedelta(days=days)
        window = AuditEvent.objects.filter(timestamp__gte=since)

        by_action = {r["action"]: r["n"] for r in window.values("action").annotate(n=Count("id"))}
        by_category = {key: 0 for key, _l, _p in activity.CATEGORIES}
        by_category["other"] = 0
        for action, n in by_action.items():
            by_category[activity.category_of(action)] += n

        category = req.GET.get("category", "")
        qs = window.select_related("actor")
        if category in activity.CATEGORY_LABELS:
            qs = qs.filter(_category_q(category))
        user = req.GET.get("user", "").strip()[:150]
        if user:
            qs = qs.filter(actor_label__iexact=user)
        q = req.GET.get("q", "").strip()[:100]
        if q:
            from django.db.models import Q
            qs = qs.filter(Q(target__icontains=q) | Q(detail__icontains=q) | Q(actor_label__icontains=q))
        from django.core.paginator import Paginator
        page = Paginator(qs, 25).get_page(req.GET.get("page"))

        day_list = [(since + timedelta(days=i)).date() for i in range(days + 1)] if days > 1 else []
        daily = {}
        if day_list:
            for r in window.annotate(d=TruncDate("timestamp")).values("d", "action").annotate(n=Count("id")):
                row = daily.setdefault(r["d"], {"all": 0, "login": 0, "failed": 0})
                row["all"] += r["n"]
                row["login"] += r["n"] if r["action"] == "auth.login" else 0
                row["failed"] += r["n"] if r["action"] in ("auth.login_failed", "auth.login_locked") else 0
        trend = charts.spec("line", [d.strftime("%d %b") for d in day_list],
                            [{"name": "All events", "values": [daily.get(d, {}).get("all", 0) for d in day_list], "color": "var(--cyan)"},
                             {"name": "Sign-ins", "values": [daily.get(d, {}).get("login", 0) for d in day_list], "color": "var(--green)"},
                             {"name": "Failed sign-ins", "values": [daily.get(d, {}).get("failed", 0) for d in day_list], "color": "var(--red)"}],
                            title="Activity per day", unit="events", empty="No activity in this period") if day_list else None
        labels = [activity.CATEGORY_LABELS.get(k, "Other") for k in by_category]
        category_chart = charts.spec("hbar", labels, [{"name": "Events", "values": list(by_category.values()), "color": "var(--cyan)"}],
                                     title="Events by category", unit="events", empty="No activity in this period")
        top_users = list(window.exclude(actor_label="").values("actor_label").annotate(n=Count("id")).order_by("-n")[:8])
        ctx.update(
            days=days, windows=self.WINDOWS, selected_category=category, selected_user=user, q=q, events=page, page_obj=page,
            categories=[(k, l) for k, l, _p in activity.CATEGORIES],
            users=AuditEvent.objects.exclude(actor_label="").values_list("actor_label", flat=True).distinct().order_by("actor_label")[:200],
            total=window.count(), by_category=by_category, logins=by_action.get("auth.login", 0),
            failed=by_action.get("auth.login_failed", 0) + by_action.get("auth.login_locked", 0),
            trend_chart=trend, category_chart=category_chart,
            user_chart=charts.spec("hbar", [u["actor_label"] for u in top_users], [{"name": "Events", "values": [u["n"] for u in top_users], "color": "var(--cyan)"}],
                                   title="Most active users", unit="events", empty="No user activity in this period"),
            admin_events=AuditEvent.objects.filter(_category_q("admin")).select_related("actor")[:8],
        )
        ctx.update(pagination_context(req, page))
        return ctx
