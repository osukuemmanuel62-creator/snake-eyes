from __future__ import annotations

from django.contrib.auth.mixins import LoginRequiredMixin
from django.views.generic import TemplateView

from . import services


class SearchView(LoginRequiredMixin, TemplateView):
    """GET-only search so results can be bookmarked; nothing is changed by searching."""

    template_name = "search/results.html"

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx.update(services.search(self.request.user, self.request.GET.get("q", "")))
        ctx["min_length"] = services.MIN_LENGTH
        return ctx
