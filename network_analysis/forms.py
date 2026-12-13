from __future__ import annotations

import re

from django import forms

from . import services

_CASE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _./#-]{0,99}$")


class ImportForm(forms.Form):
    file = forms.FileField(label="Nmap XML or packet capture file", required=False, widget=forms.ClearableFileInput(attrs={"class": "input"}))
    evidence = forms.ModelChoiceField(
        label="or choose an item from the Evidence Vault", required=False, queryset=None, empty_label="(none)",
        widget=forms.Select(attrs={"class": "input"}),
        help_text="Uses the preserved original (its hash is checked first). Best for captures you must keep as evidence.",
    )
    case_reference = forms.CharField(label="Case reference", max_length=100, required=False, widget=forms.TextInput(attrs={"class": "input"}))
    confirm = forms.BooleanField(
        label="I am authorized to analyse this data",
        error_messages={"required": "Confirm that you are authorized to analyse this data."},
        widget=forms.CheckboxInput(attrs={"class": "check"}),
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["evidence"].queryset = services.eligible_evidence()
        self.fields["evidence"].label_from_instance = lambda item: f"{item.evidence_id}: {item.original_filename}"

    def clean_case_reference(self):
        value = self.cleaned_data["case_reference"].strip()
        if value and not _CASE_RE.match(value):
            raise forms.ValidationError("Use letters, numbers, spaces and - _ . / # only (up to 100 characters).")
        return value

    def clean(self):
        cleaned = super().clean()
        has_file, has_item = bool(cleaned.get("file")), bool(cleaned.get("evidence"))
        if has_file == has_item and not self.errors.get("file") and not self.errors.get("evidence"):
            self.add_error(None, "Choose either a file to upload or an item from the vault, not both and not neither.")
        return cleaned
