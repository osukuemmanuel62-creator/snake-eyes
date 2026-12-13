from __future__ import annotations

from django.contrib import messages
from django.contrib.auth.views import LoginView, PasswordChangeView
from django.db.models import Q
from django.urls import reverse_lazy
from django.views.generic import CreateView, ListView, UpdateView

from audit import services as audit
from audit.models import AuditAction
from core.pagination import pagination_context

from . import throttle
from .forms import LoginForm, StyledPasswordChangeForm, UserCreateForm, UserUpdateForm
from .models import User
from .permissions import AdminRequiredMixin


class SnakeLoginView(LoginView):
    """Login page with brute-force throttling and audit logging."""

    template_name = "accounts/login.html"
    authentication_form = LoginForm
    redirect_authenticated_user = True

    def post(self, request, *args, **kwargs):
        username = request.POST.get("username", "")
        if throttle.is_locked(request, username):
            audit.record(AuditAction.LOGIN_LOCKED, request=request, actor_label=username)
            form = self.get_form_class()(request)  # fresh, unbound form: no password check
            response = self.render_to_response(self.get_context_data(form=form, locked=True))
            response.status_code = 429
            return response
        return super().post(request, *args, **kwargs)

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        try:  # Phase 7 is optional: without it there is simply no sign-up link
            from registration import services as registration_services
            ctx["registration_open"] = registration_services.registration_open()
        except ImportError:
            ctx["registration_open"] = False
        ctx["unverified"] = getattr(ctx.get("form"), "unverified", False)
        return ctx

    def form_valid(self, form):
        throttle.reset(self.request, form.get_user().get_username())
        return super().form_valid(form)

    def form_invalid(self, form):
        throttle.register_failure(self.request, self.request.POST.get("username", ""))
        return super().form_invalid(form)


class AccountPasswordChangeView(PasswordChangeView):
    template_name = "accounts/password_change.html"
    form_class = StyledPasswordChangeForm
    success_url = reverse_lazy("core:dashboard")

    def form_valid(self, form):
        response = super().form_valid(form)
        audit.record(AuditAction.PASSWORD_CHANGED, request=self.request, target=self.request.user.get_username())
        messages.success(self.request, "Your password was changed.")
        return response


class UserListView(AdminRequiredMixin, ListView):
    model = User
    template_name = "accounts/user_list.html"
    paginate_by = 20
    context_object_name = "users"

    def get_queryset(self):
        qs = User.objects.order_by("username")
        status = self.request.GET.get("status", "")
        try:  # Phase 7 filters: where the account came from and whether its email is verified
            if status == "pending":
                qs = qs.filter(registration__status="pending")
            elif status == "verified":
                qs = qs.filter(registration__status__in=["verified", "admin_activated"])
            elif status == "blocked":
                qs = qs.filter(registration__status="blocked")
            elif status == "public":
                qs = qs.filter(registration__isnull=False)
            elif status == "admin":
                qs = qs.filter(registration__isnull=True)
            qs = qs.select_related("registration")
        except Exception:  # registration app not installed
            pass
        q = self.request.GET.get("q", "").strip()[:100]
        if q:
            qs = qs.filter(
                Q(username__icontains=q)
                | Q(email__icontains=q)
                | Q(first_name__icontains=q)
                | Q(last_name__icontains=q)
            )
        return qs

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["q"] = self.request.GET.get("q", "").strip()[:100]
        ctx["status"] = self.request.GET.get("status", "")
        ctx.update(pagination_context(self.request, ctx["page_obj"]))
        return ctx


class UserCreateView(AdminRequiredMixin, CreateView):
    model = User
    form_class = UserCreateForm
    template_name = "accounts/user_form.html"
    success_url = reverse_lazy("accounts:user_list")

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx.update(heading="Create user", submit_label="Create user")
        return ctx

    def form_valid(self, form):
        response = super().form_valid(form)
        audit.record(
            AuditAction.USER_CREATED,
            request=self.request,
            target=self.object.get_username(),
            detail=f"role={self.object.role}",
        )
        messages.success(self.request, f"User {self.object.get_username()} was created.")
        return response


class UserUpdateView(AdminRequiredMixin, UpdateView):
    model = User
    form_class = UserUpdateForm
    template_name = "accounts/user_form.html"
    success_url = reverse_lazy("accounts:user_list")

    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        kwargs["acting_user"] = self.request.user
        return kwargs

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx.update(heading=f"Edit {self.object.get_username()}", submit_label="Save changes", editing=True)
        return ctx

    def form_valid(self, form):
        response = super().form_valid(form)
        changed = ", ".join(form.changed_data) or "no fields"
        if "is_active" in form.changed_data:
            try:  # Phase 7: keep the registration state consistent with what the administrator chose
                from registration import services as registration_services
                registration_services.admin_set_active(self.object, self.object.is_active)
            except ImportError:
                pass
        audit.record(
            AuditAction.USER_UPDATED,
            request=self.request,
            target=self.object.get_username(),
            detail=f"changed: {changed}",
        )
        messages.success(self.request, f"User {self.object.get_username()} was updated.")
        return response
