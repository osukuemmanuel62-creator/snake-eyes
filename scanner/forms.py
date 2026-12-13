from __future__ import annotations

from django import forms

from .models import AuthorizedTarget
from .urlnorm import InvalidUrl, normalize_host


class ScanForm(forms.Form):
    url = forms.CharField(
        label="Target URL",
        max_length=2048,
        widget=forms.TextInput(attrs={"class": "input", "placeholder": "https://staging.example.com/", "spellcheck": "false", "autocomplete": "off"}),
        help_text="Must match an entry on the authorized target list.",
    )
    confirm = forms.BooleanField(
        label="I confirm I am authorized to assess this target",
        error_messages={"required": "Confirm that you are authorized to assess this target."},
        widget=forms.CheckboxInput(attrs={"class": "check"}),
    )


class AuthorizedTargetForm(forms.ModelForm):
    class Meta:
        model = AuthorizedTarget
        fields = ("pattern", "description", "authorization_note", "port", "allow_lab", "is_active")
        widgets = {"authorization_note": forms.Textarea(attrs={"rows": 3})}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            css = "check" if isinstance(field.widget, forms.CheckboxInput) else "input"
            field.widget.attrs["class"] = css
        self.fields["pattern"].widget.attrs.update({"spellcheck": "false", "autocomplete": "off"})

    def clean_pattern(self):
        raw = self.cleaned_data["pattern"].strip().lower()
        wildcard = raw.startswith("*.")
        try:
            if wildcard:
                base, is_ip = normalize_host(raw[2:])
                if is_ip:
                    raise InvalidUrl("A wildcard cannot be combined with an IP address.")
                if "." not in base:
                    raise InvalidUrl("A wildcard must cover a registered domain such as *.example.com, not a whole top-level domain.")
                return "*." + base
            host, _ = normalize_host(raw)
            return host
        except InvalidUrl as exc:
            raise forms.ValidationError(f"{exc} Enter only a host name, wildcard or IP address (no http://, port or path).") from None

    def clean(self):
        cleaned = super().clean()
        pattern = cleaned.get("pattern", "")
        if cleaned.get("allow_lab") and pattern.startswith("*."):
            self.add_error("allow_lab", "Lab mode applies to one exact host or IP, not to a wildcard.")
        return cleaned
