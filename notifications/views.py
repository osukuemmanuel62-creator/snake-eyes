from __future__ import annotations

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.paginator import Paginator
from django.shortcuts import get_object_or_404, redirect
from django.views.decorators.http import require_GET, require_POST
from django.views.generic import TemplateView

from core.pagination import pagination_context

from . import services
from .models import Notification


class NotificationListView(LoginRequiredMixin, TemplateView):
    """The signed-in user's own notifications. Nobody can see anyone else's."""

    template_name = "notifications/list.html"

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        req = self.request
        qs = Notification.objects.filter(recipient=req.user)
        show = req.GET.get("show", "all")
        if show == "unread":
            qs = qs.filter(read_at__isnull=True)
        kind = req.GET.get("kind", "")
        if kind in Notification.Kind.values:
            qs = qs.filter(kind=kind)
        page = Paginator(qs, 20).get_page(req.GET.get("page"))
        ctx.update(
            notifications=page, page_obj=page, show=show if show == "unread" else "all", selected_kind=kind,
            kinds=Notification.Kind.choices, unread=services.unread_count(req.user),
            total=Notification.objects.filter(recipient=req.user).count(),
        )
        ctx.update(pagination_context(req, page))
        return ctx


@login_required
@require_GET
def open_notification(request, pk):
    """Mark one notification read and go to what it is about."""
    note = get_object_or_404(Notification, pk=pk, recipient=request.user)
    services.mark_read(request.user, note.pk)
    return redirect(services.safe_internal_path(note.url) or "notifications:list")


@login_required
@require_POST
def mark_read(request, pk):
    get_object_or_404(Notification, pk=pk, recipient=request.user)
    services.mark_read(request.user, pk)
    return redirect("notifications:list")


@login_required
@require_POST
def mark_all_read(request):
    n = services.mark_all_read(request.user)
    messages.success(request, f"{n} notification{'s' if n != 1 else ''} marked as read." if n else "Nothing to mark: you are all caught up.")
    return redirect("notifications:list")
