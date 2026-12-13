"""Phase 7 settings. Added to the project by ONE line at the end of snakeeyes/settings.py:

    from registration.settings_phase7 import apply; apply(globals())  # Phase 7

Keeping everything here means your existing settings.py (including any Render-specific changes) is not rewritten.
Nothing here contains a secret: every credential is read from environment variables.
"""

from __future__ import annotations

import os


def _bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    return default if value is None or value == "" else value.strip().lower() in {"1", "true", "yes", "on"}


def apply(ns: dict) -> None:
    debug = bool(ns.get("DEBUG", False))

    apps = list(ns.get("INSTALLED_APPS", []))
    if not any(a == "registration" or a.startswith("registration.") for a in apps):
        apps.append("registration")
    ns["INSTALLED_APPS"] = apps

    # --- Email --------------------------------------------------------------------------------------------------
    host = os.environ.get("EMAIL_HOST", "").strip()
    explicit = os.environ.get("EMAIL_BACKEND", "").strip()
    backend = explicit or ("django.core.mail.backends.smtp.EmailBackend" if host else "django.core.mail.backends.console.EmailBackend")
    # No SMTP server configured: in development the code is printed to the terminal. In production the console backend
    # would write codes into the server logs, so registration is switched off instead (see services.email_ready).
    port = int(os.environ.get("EMAIL_PORT", "587") or 587)
    use_ssl = _bool("EMAIL_USE_SSL", False)
    use_tls = False if use_ssl else _bool("EMAIL_USE_TLS", True)
    timeout = int(os.environ.get("EMAIL_TIMEOUT", "10") or 10)
    user = os.environ.get("EMAIL_HOST_USER", "")
    password = os.environ.get("EMAIL_HOST_PASSWORD", "")

    legacy_keys = {"EMAIL_BACKEND", "EMAIL_HOST", "EMAIL_PORT", "EMAIL_HOST_USER", "EMAIL_HOST_PASSWORD", "EMAIL_USE_TLS",
                   "EMAIL_USE_SSL", "EMAIL_TIMEOUT"}
    try:
        import django
        has_mailers = django.VERSION >= (6, 1)
    except Exception:  # pragma: no cover
        has_mailers = False
    # Django 6.1 refuses to start if old EMAIL_* settings and MAILERS are both defined, so follow whichever style the
    # project already uses.
    if has_mailers and not (legacy_keys & set(ns)):
        if backend.endswith("smtp.EmailBackend"):
            options = {"host": host, "port": port, "username": user, "password": password, "use_tls": use_tls,
                       "use_ssl": use_ssl, "timeout": timeout}
            ns["MAILERS"] = {"default": {"BACKEND": backend, "OPTIONS": options}}
        else:
            ns["MAILERS"] = {"default": {"BACKEND": backend}}
    else:
        ns.update(EMAIL_BACKEND=backend, EMAIL_HOST=host, EMAIL_PORT=port, EMAIL_HOST_USER=user, EMAIL_HOST_PASSWORD=password,
                  EMAIL_USE_TLS=use_tls, EMAIL_USE_SSL=use_ssl, EMAIL_TIMEOUT=timeout)
    ns["DEFAULT_FROM_EMAIL"] = os.environ.get("DEFAULT_FROM_EMAIL") or user or "Snake Eyes <no-reply@localhost>"

    # --- Public registration ------------------------------------------------------------------------------------
    # On by default only in development. In production it must be switched on deliberately.
    ns["REGISTRATION_ENABLED"] = _bool("SNAKEEYES_PUBLIC_REGISTRATION", debug)
    ns["REGISTRATION_TRUST_FORWARDED_FOR"] = _bool("REGISTRATION_TRUST_FORWARDED_FOR", False)
    ns["REGISTRATION_OTP_TTL_MINUTES"] = int(os.environ.get("REGISTRATION_OTP_TTL_MINUTES", "10"))
    ns["REGISTRATION_OTP_MAX_ATTEMPTS"] = 5  # wrong guesses per code
    ns["REGISTRATION_ACCOUNT_MAX_FAILURES"] = 10  # wrong guesses per account before a lock
    ns["REGISTRATION_LOCK_MINUTES"] = 15
    ns["REGISTRATION_RESEND_COOLDOWN_SECONDS"] = 60
    ns["REGISTRATION_RESENDS_PER_HOUR"] = 5
    ns["REGISTRATION_IP_REGISTER_PER_HOUR"] = 10
    ns["REGISTRATION_IP_VERIFY_PER_15_MIN"] = 30
    ns["REGISTRATION_IP_RESEND_PER_HOUR"] = 10
