"""Reusable view mixins that enforce authentication and role-based access."""

from __future__ import annotations

from django.contrib.auth.mixins import AccessMixin
from django.core.exceptions import PermissionDenied

from .models import Role


class RoleRequiredMixin(AccessMixin):
    """Require a logged-in, active user whose role is in ``allowed_roles``.

    * Anonymous visitors are redirected to the login page.
    * Logged-in users with the wrong role receive HTTP 403.
    """

    allowed_roles: tuple[str, ...] = ()

    def dispatch(self, request, *args, **kwargs):
        user = request.user
        if not user.is_authenticated:
            return self.handle_no_permission()  # redirects to login
        if not user.is_active or user.role not in self.allowed_roles:
            raise PermissionDenied
        return super().dispatch(request, *args, **kwargs)


class AdminRequiredMixin(RoleRequiredMixin):
    allowed_roles = (Role.ADMIN,)
