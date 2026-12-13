from __future__ import annotations

import logging

from django.contrib import messages
from django.shortcuts import redirect, render
from django.views import View
from django.views.decorators.cache import never_cache
from django.utils.decorators import method_decorator
from django.views.generic import FormView, TemplateView

from accounts.models import Role, User
from accounts.permissions import AdminRequiredMixin
from audit import services as audit

from . import audit_labels as A
from . import services, throttle
from .forms import RegistrationForm, ResendForm, VerifyForm
from .models import RegistrationProfile, Status

logger = logging.getLogger("snakeeyes.registration")
SESSION_EMAIL = "registration_email"
CHECK_EMAIL_MESSAGE = (
    "If those details can be used to create an account, we have sent a 6-digit code to your email address. "
    "It expires in {minutes} minutes."
)


def _ttl() -> int:
    from django.conf import settings
    return int(getattr(settings, "REGISTRATION_OTP_TTL_MINUTES", 10))


def _cfg(name, default):
    from django.conf import settings
    return int(getattr(settings, name, default))


class PublicView(FormView):
    """Common behaviour: signed-in users are sent home; responses are never cached."""

    @method_decorator(never_cache)
    def dispatch(self, request, *args, **kwargs):
        if request.user.is_authenticated:
            return redirect("core:dashboard")
        return super().dispatch(request, *args, **kwargs)

    def too_many(self, form, message):
        response = self.render_to_response(self.get_context_data(form=form, throttled=message))
        response.status_code = 429
        return response


class RegisterView(PublicView):
    template_name = "registration/register.html"
    form_class = RegistrationForm

    def dispatch(self, request, *args, **kwargs):
        if not request.user.is_authenticated and not services.registration_open():
            return render(request, "registration/closed.html", status=503)
        return super().dispatch(request, *args, **kwargs)

    def form_valid(self, form):
        ip = throttle.client_ip(self.request)
        if not throttle.allow("register", ip, _cfg("REGISTRATION_IP_REGISTER_PER_HOUR", 10), 3600):
            audit.record(A.BLOCKED_ATTEMPT, request=self.request, actor_label="anonymous", detail="registration")
            return self.too_many(form, "Too many registration attempts from this network. Please try again later.")
        if form.is_bot:
            # Pretend it worked; create nothing.
            self.request.session[SESSION_EMAIL] = form.cleaned_data["email"]
            return redirect("registration:verify")
        result = services.register(self.request, form.cleaned_data)
        self.request.session[SESSION_EMAIL] = form.cleaned_data["email"]
        if result.created and not result.emailed:
            messages.warning(self.request, "Your account was created, but we could not send the email. Use “Send a new code” below in a minute.")
        else:
            messages.success(self.request, CHECK_EMAIL_MESSAGE.format(minutes=_ttl()))
        return redirect("registration:verify")


class VerifyView(PublicView):
    template_name = "registration/verify.html"
    form_class = VerifyForm

    def get_initial(self):
        return {"email": self.request.session.get(SESSION_EMAIL, "")}

    def form_valid(self, form):
        ip = throttle.client_ip(self.request)
        if not throttle.allow("verify", ip, _cfg("REGISTRATION_IP_VERIFY_PER_15_MIN", 30), 900):
            return self.too_many(form, "Too many attempts from this network. Wait a few minutes and try again.")
        if services.verify(self.request, form.cleaned_data["email"], form.cleaned_data["code"]):
            self.request.session.pop(SESSION_EMAIL, None)
            return redirect("registration:activated")
        form.add_error(None, services.GENERIC_FAILURE)
        return self.form_invalid(form)


class ResendView(PublicView):
    template_name = "registration/resend.html"
    form_class = ResendForm

    def get_initial(self):
        return {"email": self.request.session.get(SESSION_EMAIL, "")}

    def form_valid(self, form):
        ip = throttle.client_ip(self.request)
        if not throttle.allow("resend", ip, _cfg("REGISTRATION_IP_RESEND_PER_HOUR", 10), 3600):
            return self.too_many(form, "Too many requests from this network. Please try again later.")
        if services.email_ready():
            services.resend(self.request, form.cleaned_data["email"])
        self.request.session[SESSION_EMAIL] = form.cleaned_data["email"]
        messages.success(self.request, "If that address is waiting for verification, we have sent a new code. "
                                       "Codes can be requested once a minute, up to five times an hour.")
        return redirect("registration:verify")


@method_decorator(never_cache, name="dispatch")
class ActivatedView(TemplateView):
    template_name = "registration/activated.html"


class DeactivateUserView(AdminRequiredMixin, View):
    """POST only. Administrators can deactivate any account except their own and the last active administrator."""

    http_method_names = ["post"]

    def post(self, request, pk):
        target = User.objects.filter(pk=pk).first()
        if target is None:
            return self._back(request, "That user does not exist.", error=True)
        if target.pk == request.user.pk:
            return self._back(request, "You cannot deactivate your own account.", error=True)
        if target.role == Role.ADMIN and target.is_active and not User.objects.filter(role=Role.ADMIN, is_active=True).exclude(pk=target.pk).exists():
            return self._back(request, "You cannot deactivate the last active administrator.", error=True)
        if target.is_active or RegistrationProfile.objects.filter(user=target, status=Status.PENDING).exists():
            target.is_active = False
            target.save(update_fields=["is_active"])
            services.admin_set_active(target, False)
            audit.record(A.DEACTIVATED, request=request, target=target.get_username())
            messages.success(request, f"{target.get_username()} was deactivated and can no longer sign in.")
        else:
            messages.info(request, f"{target.get_username()} is already deactivated.")
        return redirect("accounts:user_list")

    def _back(self, request, text, error=False):
        (messages.error if error else messages.info)(request, text)
        return redirect("accounts:user_list")
