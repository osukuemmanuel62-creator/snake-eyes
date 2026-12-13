from __future__ import annotations

from django import forms

from audit.models import AuditAction
from cases.models import InvestigationCase


class AuditReportForm(forms.Form):
    start = forms.DateField(label="From (UTC date)", widget=forms.DateInput(attrs={"class": "input", "type": "date"}))
    end = forms.DateField(label="To (UTC date, inclusive)", widget=forms.DateInput(attrs={"class": "input", "type": "date"}))
    action = forms.ChoiceField(label="Event type", required=False, choices=[("", "All events"), *AuditAction.choices], widget=forms.Select(attrs={"class": "input"}))


class CaseSelectForm(forms.Form):
    case = forms.ModelChoiceField(queryset=InvestigationCase.objects.all(), label="Case", empty_label="Choose a case", widget=forms.Select(attrs={"class": "input"}))
