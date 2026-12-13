from __future__ import annotations

import re

from django import forms
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError

from accounts.models import User

from .services import CODE_LENGTH, normalize_email

RESERVED_USERNAMES = {"admin", "administrator", "root", "system", "support", "snakeeyes", "snake_eyes", "staff", "security", "owner"}


def _style(form: forms.BaseForm) -> None:
    for field in form.fields.values():
        if not isinstance(field.widget, forms.HiddenInput):
            field.widget.attrs["class"] = f"{field.widget.attrs.get('class', '')} input".strip()


class RegistrationForm(forms.Form):
    """Deliberately has no role field. Whatever the browser sends for a role is ignored."""

    username = forms.CharField(max_length=150, label="Username", strip=True,
                               help_text="Letters, digits and @ . + - _ only.")
    first_name = forms.CharField(max_length=150, label="First name", strip=True)
    last_name = forms.CharField(max_length=150, label="Last name", strip=True)
    email = forms.EmailField(max_length=254, label="Email address")
    password1 = forms.CharField(label="Password", strip=False, widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}))
    password2 = forms.CharField(label="Confirm password", strip=False, widget=forms.PasswordInput(attrs={"autocomplete": "new-password"}))
    # Honeypot: real people never see or fill this. Bots often do.
    website = forms.CharField(required=False, widget=forms.TextInput(attrs={"tabindex": "-1", "autocomplete": "off"}), label="Leave this empty")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _style(self)
        self.fields["username"].widget.attrs.update({"autocomplete": "username", "autofocus": True, "spellcheck": "false"})
        self.fields["first_name"].widget.attrs["autocomplete"] = "given-name"
        self.fields["last_name"].widget.attrs["autocomplete"] = "family-name"
        self.fields["email"].widget.attrs.update({"autocomplete": "email", "spellcheck": "false"})
        self.fields["website"].widget.attrs["class"] = ""

    @property
    def is_bot(self) -> bool:
        return bool(self.cleaned_data.get("website"))

    def clean_username(self):
        username = self.cleaned_data["username"]
        User.username_validator(username)
        if username.lower() in RESERVED_USERNAMES:
            raise ValidationError("That username is reserved. Choose another.")
        if User.objects.filter(username__iexact=username).exists():
            raise ValidationError("That username is already taken. Choose another.")
        return username

    def clean_email(self):
        return normalize_email(self.cleaned_data["email"])  # duplicates are handled without revealing them

    def clean(self):
        cleaned = super().clean()
        p1, p2 = cleaned.get("password1"), cleaned.get("password2")
        if p1 and p2 and p1 != p2:
            self.add_error("password2", "The two passwords do not match.")
        elif p1:
            probe = User(username=cleaned.get("username", ""), first_name=cleaned.get("first_name", ""),
                         last_name=cleaned.get("last_name", ""), email=cleaned.get("email", ""))
            try:
                validate_password(p1, user=probe)
            except ValidationError as exc:
                self.add_error("password1", exc)
        return cleaned


class VerifyForm(forms.Form):
    email = forms.EmailField(max_length=254, label="Email address")
    code = forms.CharField(label="Verification code", max_length=12, strip=True,
                           widget=forms.TextInput(attrs={"inputmode": "numeric", "autocomplete": "one-time-code",
                                                         "pattern": r"[0-9 ]*", "placeholder": "123456"}))

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _style(self)
        self.fields["email"].widget.attrs.update({"autocomplete": "email", "spellcheck": "false"})
        self.fields["code"].widget.attrs["class"] += " otp-input"

    def clean_email(self):
        return normalize_email(self.cleaned_data["email"])

    def clean_code(self):
        code = re.sub(r"\s+", "", self.cleaned_data["code"])
        if not (code.isascii() and code.isdigit() and len(code) == CODE_LENGTH):
            raise ValidationError(f"Enter the {CODE_LENGTH}-digit code from your email.")
        return code


class ResendForm(forms.Form):
    email = forms.EmailField(max_length=254, label="Email address")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _style(self)
        self.fields["email"].widget.attrs.update({"autocomplete": "email", "spellcheck": "false", "autofocus": True})

    def clean_email(self):
        return normalize_email(self.cleaned_data["email"])
