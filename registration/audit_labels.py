"""Audit action names written by public registration. Details never contain passwords, codes or email addresses."""

CREATED = "registration.created"
CODE_SENT = "registration.code_sent"
CODE_FAILED = "registration.code_failed"
LOCKED = "registration.locked"
VERIFIED = "registration.verified"
RESENT = "registration.resent"
DUPLICATE = "registration.duplicate"
BLOCKED_ATTEMPT = "registration.throttled"
DEACTIVATED = "user.deactivated"
ADMIN_ACTIVATED = "user.activated"

LABELS = {
    CREATED: "Public account registered (unverified)",
    CODE_SENT: "Verification code sent",
    CODE_FAILED: "Verification code rejected",
    LOCKED: "Verification locked after repeated failures",
    VERIFIED: "Email verified, account activated",
    RESENT: "New verification code requested",
    DUPLICATE: "Registration with an existing email",
    BLOCKED_ATTEMPT: "Registration request rate-limited",
    DEACTIVATED: "Account deactivated by administrator",
    ADMIN_ACTIVATED: "Account activated by administrator",
}

CATEGORY = ("registration", "Public registration", ("registration.",))
