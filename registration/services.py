"""Registration, code generation, verification and administrator hooks.

Security rules implemented here:
* the role is always REVIEWER and is never read from the request;
* codes are random, single-use, time-limited, and stored only as a keyed hash;
* wrong guesses are limited per code and per account, in the database;
* nothing here ever logs or audits a password, a code, or an email address;
* callers get the same answer whether or not an email address is already registered.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
from dataclasses import dataclass
from datetime import timedelta

from django.conf import settings
from django.core.cache import cache
from django.core.mail import send_mail
from django.db import IntegrityError, transaction
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone

from accounts.models import Role, User
from audit import services as audit

from . import audit_labels as A
from .models import EmailOTP, RegistrationProfile, Status

logger = logging.getLogger("snakeeyes.registration")

CODE_LENGTH = 6


def _cfg(name: str, default):
    return getattr(settings, name, default)


# --------------------------------------------------------------------------- availability
def _mail_setup() -> tuple[str, str]:
    """(backend path, SMTP host) for the default mailer, whichever email settings style the project uses."""
    mailers = getattr(settings, "MAILERS", None)
    if mailers and "default" in mailers:
        cfg = mailers["default"]
        return cfg.get("BACKEND", "django.core.mail.backends.smtp.EmailBackend"), (cfg.get("OPTIONS") or {}).get("host") or ""
    return getattr(settings, "EMAIL_BACKEND", ""), getattr(settings, "EMAIL_HOST", "")


def email_ready() -> bool:
    """False when codes could not be delivered safely (production with no mail server configured)."""
    backend, host = _mail_setup()
    if backend.endswith("smtp.EmailBackend"):
        return bool(host)
    if backend.endswith("console.EmailBackend"):
        return bool(settings.DEBUG)  # never print codes into production logs
    return True  # locmem / file / custom backends (tests, special setups)


def registration_open() -> bool:
    return bool(_cfg("REGISTRATION_ENABLED", False)) and email_ready()


# --------------------------------------------------------------------------- codes
def normalize_email(email: str) -> str:
    return (email or "").strip().lower()


def _digest(salt: str, code: str) -> str:
    key = f"snakeeyes-otp:{settings.SECRET_KEY}".encode("utf-8")
    return hmac.new(key, f"{salt}:{code}".encode("utf-8"), hashlib.sha256).hexdigest()


def new_code() -> str:
    return f"{secrets.randbelow(10 ** CODE_LENGTH):0{CODE_LENGTH}d}"


def issue_code(profile: RegistrationProfile) -> str:
    """Invalidate every earlier code and create a fresh one. Returns the plain code (for the email only)."""
    now = timezone.now()
    profile.codes.filter(consumed_at__isnull=True, invalidated_at__isnull=True).update(invalidated_at=now)
    code = new_code()
    salt = secrets.token_hex(16)
    EmailOTP.objects.create(
        profile=profile,
        salt=salt,
        code_hash=_digest(salt, code),
        expires_at=now + timedelta(minutes=int(_cfg("REGISTRATION_OTP_TTL_MINUTES", 10))),
    )
    window = timedelta(hours=1)
    if not profile.send_window_started_at or now - profile.send_window_started_at >= window:
        profile.send_window_started_at, profile.send_count = now, 0
    profile.send_count += 1
    profile.last_code_sent_at = now
    profile.save(update_fields=["send_window_started_at", "send_count", "last_code_sent_at"])
    return code


def send_code_email(user: User, code: str) -> bool:
    """Send the code. Returns False on failure; the failure is logged without the code or the address."""
    ttl = int(_cfg("REGISTRATION_OTP_TTL_MINUTES", 10))
    body = render_to_string("registration/email/code.txt", {"user": user, "code": code, "minutes": ttl})
    try:
        send_mail("Your Snake Eyes verification code", body, None, [user.email], fail_silently=False)
        return True
    except Exception as exc:  # SMTP errors vary; never let one break the page
        logger.error("Verification email could not be sent for user id %s (%s).", user.pk, type(exc).__name__)
        return False


def _send_notice(request, email: str) -> None:
    """Tell the owner of an existing address that someone tried to register with it. At most once an hour per address."""
    token = hashlib.sha256(email.encode("utf-8")).hexdigest()[:32]
    if not cache.add(f"reg:notice:{token}", 1, 3600):
        return
    body = render_to_string("registration/email/existing.txt", {
        "login_url": request.build_absolute_uri(reverse("accounts:login")),
        "resend_url": request.build_absolute_uri(reverse("registration:resend")),
    })
    try:
        send_mail("Snake Eyes account notice", body, None, [email], fail_silently=False)
    except Exception as exc:
        logger.error("Account notice email failed (%s).", type(exc).__name__)


# --------------------------------------------------------------------------- registration
@dataclass
class RegisterResult:
    created: bool
    emailed: bool = True


def register(request, data: dict) -> RegisterResult:
    """Create an inactive reviewer account and email a code. If the email is already used, create nothing and
    notify the address owner instead; the caller shows the same screen either way."""
    email = normalize_email(data["email"])
    username = data["username"]

    if User.objects.filter(email__iexact=email).exists() or RegistrationProfile.objects.filter(email_key=email).exists():
        audit.record(A.DUPLICATE, request=request, actor_label="anonymous", detail="existing email")
        _send_notice(request, email)
        return RegisterResult(created=False)

    try:
        with transaction.atomic():
            user = User(
                username=username,
                first_name=data["first_name"],
                last_name=data["last_name"],
                email=email,
                role=Role.REVIEWER,  # fixed: never taken from the browser
                is_active=False,
                is_staff=False,
                is_superuser=False,
            )
            user.set_password(data["password1"])
            user.save()
            profile = RegistrationProfile.objects.create(user=user, email_key=email)
            code = issue_code(profile)
    except IntegrityError:  # a simultaneous request took the username or email first
        _send_notice(request, email)
        return RegisterResult(created=False)

    audit.record(A.CREATED, request=request, actor_label=username, target=username, detail="role=reviewer, unverified")
    emailed = send_code_email(user, code)
    audit.record(A.CODE_SENT if emailed else A.CODE_FAILED, request=request, actor_label=username, target=username,
                 detail="registration" if emailed else "email delivery failed")
    return RegisterResult(created=True, emailed=emailed)


# --------------------------------------------------------------------------- verification
GENERIC_FAILURE = (
    "That code is incorrect, has expired or was already used, or too many attempts were made. "
    "Check the code in your email, or request a new one."
)


def verify(request, email: str, code: str) -> bool:
    """Check a code and, if right, activate the account. The caller shows one generic message on False."""
    email = normalize_email(email)
    now = timezone.now()
    code = (code or "").strip()

    with transaction.atomic():
        profile = (
            RegistrationProfile.objects.select_for_update()
            .select_related("user")
            .filter(email_key=email)
            .first()
        )
        otp = None
        if profile is not None and profile.status == Status.PENDING:
            if profile.locked_until and profile.locked_until > now:
                profile = None  # locked: behave exactly like "no such account"
            else:
                otp = profile.codes.select_for_update().filter(consumed_at__isnull=True, invalidated_at__isnull=True,
                                                               expires_at__gt=now).order_by("-created_at").first()
        else:
            profile = None

        if profile is None or otp is None:
            _digest("dummy", code)  # keep timing similar whether or not the account exists
            return False

        if otp.attempts >= int(_cfg("REGISTRATION_OTP_MAX_ATTEMPTS", 5)):
            otp.invalidated_at = now
            otp.save(update_fields=["invalidated_at"])
            return False

        if hmac.compare_digest(_digest(otp.salt, code), otp.code_hash):
            otp.consumed_at = now
            otp.save(update_fields=["consumed_at"])
            profile.codes.filter(consumed_at__isnull=True, invalidated_at__isnull=True).update(invalidated_at=now)
            profile.status = Status.VERIFIED
            profile.verified_at = now
            profile.failed_attempts = 0
            profile.locked_until = None
            profile.save(update_fields=["status", "verified_at", "failed_attempts", "locked_until"])
            user = profile.user
            user.is_active = True
            user.save(update_fields=["is_active"])
            audit.record(A.VERIFIED, request=request, actor_label=user.get_username(), target=user.get_username(),
                         detail="role=reviewer")
            return True

        otp.attempts += 1
        if otp.attempts >= int(_cfg("REGISTRATION_OTP_MAX_ATTEMPTS", 5)):
            otp.invalidated_at = now
        otp.save(update_fields=["attempts", "invalidated_at"])
        profile.failed_attempts += 1
        locked = profile.failed_attempts >= int(_cfg("REGISTRATION_ACCOUNT_MAX_FAILURES", 10))
        if locked:
            profile.locked_until = now + timedelta(minutes=int(_cfg("REGISTRATION_LOCK_MINUTES", 15)))
            profile.failed_attempts = 0
        profile.save(update_fields=["failed_attempts", "locked_until"])
        name = profile.user.get_username()
        audit.record(A.LOCKED if locked else A.CODE_FAILED, request=request, actor_label=name, target=name,
                     detail="account locked" if locked else "wrong code")
        return False


def resend(request, email: str) -> None:
    """Send a new code if the address belongs to an account awaiting verification and the limits allow it.
    Callers always show the same message, so nothing is revealed about the address."""
    email = normalize_email(email)
    now = timezone.now()
    with transaction.atomic():
        profile = RegistrationProfile.objects.select_for_update().select_related("user").filter(email_key=email).first()
        if profile is None or profile.status != Status.PENDING:
            return
        cooldown = timedelta(seconds=int(_cfg("REGISTRATION_RESEND_COOLDOWN_SECONDS", 60)))
        if profile.last_code_sent_at and now - profile.last_code_sent_at < cooldown:
            return
        in_window = profile.send_window_started_at and now - profile.send_window_started_at < timedelta(hours=1)
        if in_window and profile.send_count >= int(_cfg("REGISTRATION_RESENDS_PER_HOUR", 5)):
            return
        code = issue_code(profile)
        user = profile.user
    emailed = send_code_email(user, code)
    audit.record(A.RESENT if emailed else A.CODE_FAILED, request=request, actor_label=user.get_username(),
                 target=user.get_username(), detail="resend" if emailed else "email delivery failed")


# --------------------------------------------------------------------------- administrator actions
def admin_set_active(user: User, active: bool) -> None:
    """Keep the registration state consistent when an administrator enables or disables an account."""
    profile = RegistrationProfile.objects.filter(user=user).first()
    if profile is None:
        return
    if active and profile.status in (Status.PENDING, Status.BLOCKED):
        profile.status = Status.ADMIN_ACTIVATED
        profile.codes.filter(consumed_at__isnull=True, invalidated_at__isnull=True).update(invalidated_at=timezone.now())
        profile.save(update_fields=["status"])
    elif not active and profile.status == Status.PENDING:
        profile.status = Status.BLOCKED  # a verification code must not be able to switch this account back on
        profile.codes.filter(consumed_at__isnull=True, invalidated_at__isnull=True).update(invalidated_at=timezone.now())
        profile.save(update_fields=["status"])


def purge_unverified(days: int, dry_run: bool = False) -> int:
    """Delete never-verified public accounts older than ``days``. Only PENDING profiles are touched."""
    cutoff = timezone.now() - timedelta(days=days)
    qs = User.objects.filter(registration__status=Status.PENDING, registration__registered_at__lt=cutoff,
                             is_active=False, is_superuser=False, is_staff=False, last_login__isnull=True)
    count = qs.count()
    if not dry_run:
        qs.delete()
    return count
