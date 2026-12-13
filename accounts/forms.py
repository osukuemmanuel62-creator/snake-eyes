from __future__ import annotations

from django import forms
from django.contrib.auth.forms import AuthenticationForm, PasswordChangeForm, UserCreationForm

from .models import Role, User


def _style_fields(form: forms.BaseForm) -> None:
    """Give every widget the Snake Eyes CSS class."""
    for field in form.fields.values():
        widget = field.widget
        css = "check" if isinstance(widget, forms.CheckboxInput) else "input"
        widget.attrs["class"] = f"{widget.attrs.get('class', '')} {css}".strip()


class LoginForm(AuthenticationForm):
    # One generic message: never reveal whether the username exists.
    error_messages = {
        "invalid_login": "Incorrect username or password. Check both and try again.",
        "inactive": "This account is disabled. Ask an administrator to re-enable it.",
    }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _style_fields(self)
        self.fields["username"].widget.attrs.update(
            {"autocomplete": "username", "autofocus": True, "spellcheck": "false"}
        )
        self.fields["password"].widget.attrs.update({"autocomplete": "current-password"})


class UserCreateForm(UserCreationForm):
    class Meta(UserCreationForm.Meta):
        model = User
        fields = ("username", "first_name", "last_name", "email", "role")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _style_fields(self)
        self.fields["email"].required = True
        self.fields["password1"].widget.attrs["autocomplete"] = "new-password"
        self.fields["password2"].widget.attrs["autocomplete"] = "new-password"


class UserUpdateForm(forms.ModelForm):
    class Meta:
        model = User
        fields = ("first_name", "last_name", "email", "role", "is_active")
        labels = {"is_active": "Account is active (can sign in)"}

    def __init__(self, *args, acting_user: User | None = None, **kwargs):
        super().__init__(*args, **kwargs)
        self.acting_user = acting_user
        _style_fields(self)

    def clean(self):
        cleaned = super().clean()
        role = cleaned.get("role")
        is_active = cleaned.get("is_active")
        if self.instance.is_superuser and role is not None and role != Role.ADMIN:
            raise forms.ValidationError("Superusers are always administrators.")
        if self.acting_user is not None and self.instance.pk == self.acting_user.pk:
            if role != Role.ADMIN or not is_active:
                raise forms.ValidationError(
                    "You cannot remove your own administrator access or disable your own account. "
                    "Ask another administrator to do it."
                )
        return cleaned


class StyledPasswordChangeForm(PasswordChangeForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _style_fields(self)
        self.fields["old_password"].widget.attrs["autocomplete"] = "current-password"
        self.fields["new_password1"].widget.attrs["autocomplete"] = "new-password"
        self.fields["new_password2"].widget.attrs["autocomplete"] = "new-password"
