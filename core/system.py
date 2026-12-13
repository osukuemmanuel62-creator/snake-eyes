"""Read-only facts about the running installation, shown on the Settings page."""

from __future__ import annotations

import platform
from dataclasses import dataclass

import django
from django.conf import settings
from django.db import connection


@dataclass
class Check:
    label: str
    value: str
    status: str  # "ok" or "review"
    note: str


def _min_password_length() -> int:
    for validator in settings.AUTH_PASSWORD_VALIDATORS:
        if validator["NAME"].endswith("MinimumLengthValidator"):
            return validator.get("OPTIONS", {}).get("min_length", 8)
    return 0


def runtime_info() -> list[tuple[str, str]]:
    return [
        ("Application", f"{settings.APP_NAME} {settings.APP_VERSION}"),
        ("Python", platform.python_version()),
        ("Django", django.get_version()),
        ("Database engine", connection.vendor),
        ("Time zone", settings.TIME_ZONE),
    ]


def security_checks() -> list[Check]:
    def ok(flag: bool) -> str:
        return "ok" if flag else "review"

    min_len = _min_password_length()
    return [
        Check("Debug mode", "On" if settings.DEBUG else "Off", ok(not settings.DEBUG),
              "Debug pages expose internals. Keep this off anywhere except your own machine."),
        Check("Session cookie: Secure", "Yes" if settings.SESSION_COOKIE_SECURE else "No",
              ok(settings.SESSION_COOKIE_SECURE), "Secure cookies are only sent over HTTPS."),
        Check("Session cookie: HttpOnly", "Yes" if settings.SESSION_COOKIE_HTTPONLY else "No",
              ok(settings.SESSION_COOKIE_HTTPONLY), "Stops page scripts from reading the session cookie."),
        Check("Session cookie: SameSite", str(settings.SESSION_COOKIE_SAMESITE),
              ok(settings.SESSION_COOKIE_SAMESITE in {"Lax", "Strict"}), "Limits cross-site request forgery."),
        Check("Redirect HTTP to HTTPS", "Yes" if settings.SECURE_SSL_REDIRECT else "No",
              ok(settings.SECURE_SSL_REDIRECT), "Expected in production. Disabled by default in local debug mode."),
        Check("HSTS", f"{settings.SECURE_HSTS_SECONDS} seconds" if settings.SECURE_HSTS_SECONDS else "Off",
              ok(settings.SECURE_HSTS_SECONDS > 0), "Tells browsers to always use HTTPS for this site."),
        Check("Clickjacking protection", str(settings.X_FRAME_OPTIONS),
              ok(settings.X_FRAME_OPTIONS in {"DENY", "SAMEORIGIN"}), "Prevents the app being framed by other sites."),
        Check("Minimum password length", str(min_len), ok(min_len >= 12), "Applies to new and changed passwords."),
        Check("Session lifetime", f"{settings.SESSION_COOKIE_AGE // 3600} hours",
              ok(settings.SESSION_COOKIE_AGE <= 12 * 3600), "Shorter sessions limit exposure of a stolen cookie."),
    ]
