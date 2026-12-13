from __future__ import annotations

from datetime import date

from django import forms

from cases.forms import LimitedChoiceField, _UserChoice
from cases.models import InvestigationCase
from scanner.models import Severity

from . import services
from .models import Threat, ThreatAsset

INPUT = {"class": "input"}


def _clean_text(value: str, message: str) -> str:
    value = value.strip()
    if not value:
        raise forms.ValidationError(message)
    return value


class ThreatForm(forms.Form):
    title = forms.CharField(max_length=200, widget=forms.TextInput(attrs=INPUT))
    description = forms.CharField(max_length=5000, required=False, widget=forms.Textarea(attrs={**INPUT, "rows": 5}))
    category = forms.ChoiceField(choices=Threat.Category.choices, initial=Threat.Category.OTHER, widget=forms.Select(attrs=INPUT))
    severity = forms.TypedChoiceField(choices=Severity.choices, coerce=int, initial=Severity.MEDIUM, widget=forms.Select(attrs=INPUT))
    source = forms.CharField(max_length=200, required=False, widget=forms.TextInput(attrs=INPUT),
                             help_text="Who or what reported it, for example a ticket number or advisory name.")
    first_seen = forms.DateField(required=False, widget=forms.DateInput(attrs={**INPUT, "type": "date"}), help_text="When the threat was first observed or reported.")

    def clean_title(self):
        return _clean_text(self.cleaned_data["title"], "Enter a title.")

    def clean_first_seen(self):
        value = self.cleaned_data.get("first_seen")
        if value and value > date.today():
            raise forms.ValidationError("The date cannot be in the future.")
        return value


class ThreatCreateForm(ThreatForm):
    owner = _UserChoice(queryset=None, required=False, empty_label="(no owner yet)", widget=forms.Select(attrs=INPUT))

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["owner"].queryset = services.owners()


class StatusForm(forms.Form):
    status = forms.ChoiceField(choices=Threat.Status.choices, widget=forms.Select(attrs=INPUT))


class OwnerForm(forms.Form):
    owner = _UserChoice(queryset=None, required=False, empty_label="(no owner)", widget=forms.Select(attrs=INPUT))

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["owner"].queryset = services.owners()


class NoteForm(forms.Form):
    body = forms.CharField(max_length=3000, widget=forms.Textarea(attrs={**INPUT, "rows": 3}), label="Investigation note")

    def clean_body(self):
        return _clean_text(self.cleaned_data["body"], "Write a note first.")


class AssetForm(forms.Form):
    name = forms.CharField(max_length=200, widget=forms.TextInput(attrs=INPUT), label="Asset or system",
                           help_text="A hostname, application, account name or data set. Never enter passwords or keys.")
    asset_type = forms.ChoiceField(choices=ThreatAsset.AssetType.choices, widget=forms.Select(attrs=INPUT), label="Type")
    impact = forms.CharField(max_length=300, required=False, widget=forms.TextInput(attrs=INPUT), label="How it is affected")

    def clean_name(self):
        return _clean_text(self.cleaned_data["name"], "Enter the asset name.")


class LinkCaseForm(forms.Form):
    case = LimitedChoiceField(queryset=InvestigationCase.objects.all(), empty_label="Choose a case", widget=forms.Select(attrs=INPUT), label="Investigation case")
