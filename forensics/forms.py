from __future__ import annotations

import re

from django import forms

_CASE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _./#-]{0,99}$")


def _case_reference(value: str) -> str:
    value = value.strip()
    if value and not _CASE_RE.match(value):
        raise forms.ValidationError("Use letters, numbers, spaces and - _ . / # only (up to 100 characters).")
    return value


class UploadForm(forms.Form):
    description = forms.CharField(
        label="Short description", max_length=300, required=False,
        widget=forms.TextInput(attrs={"class": "input"}), help_text="What is this item? For example: Laptop disk image, suspect 1.",
    )
    case_reference = forms.CharField(
        label="Case reference", max_length=100, required=False,
        widget=forms.TextInput(attrs={"class": "input"}), help_text="Your own case or ticket number. Phase 5 will link this to case records.",
    )
    source_note = forms.CharField(
        label="Acquisition note", max_length=2000, required=False,
        widget=forms.Textarea(attrs={"class": "input", "rows": 3}),
        help_text="Where, when and how the item was obtained (device, person, method).",
    )
    confirm = forms.BooleanField(
        label="I am authorized to examine this file",
        error_messages={"required": "Confirm that you are authorized to examine this file."},
        widget=forms.CheckboxInput(attrs={"class": "check"}),
    )
    file = forms.FileField(label="Evidence file", widget=forms.ClearableFileInput(attrs={"class": "input"}),
                           error_messages={"required": "Choose a file to upload."})

    def clean_case_reference(self):
        return _case_reference(self.cleaned_data["case_reference"])


class NoteForm(forms.Form):
    body = forms.CharField(
        label="Add a note", max_length=2000, strip=True,
        widget=forms.Textarea(attrs={"class": "input", "rows": 3}),
        help_text="Notes are permanent. They cannot be edited or deleted.",
    )


class DetailsForm(forms.Form):
    description = forms.CharField(label="Short description", max_length=300, required=False, widget=forms.TextInput(attrs={"class": "input"}))
    case_reference = forms.CharField(label="Case reference", max_length=100, required=False, widget=forms.TextInput(attrs={"class": "input"}))

    def clean_case_reference(self):
        return _case_reference(self.cleaned_data["case_reference"])
