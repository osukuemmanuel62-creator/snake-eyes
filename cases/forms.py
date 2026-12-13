from __future__ import annotations

from django import forms
from django.forms.models import ModelChoiceIterator

from forensics.models import EvidenceItem
from network_analysis.models import NetworkImport
from scanner.models import Scan, Severity

from . import services
from .models import CaseFinding, CaseRemediation, InvestigationCase

INPUT = {"class": "input"}


class _LimitedIterator(ModelChoiceIterator):
    """Show only the 200 newest choices; validation still accepts any queryset member."""

    def __iter__(self):
        if self.field.empty_label is not None:
            yield ("", self.field.empty_label)
        for obj in self.queryset.order_by("-pk")[:200]:
            yield self.choice(obj)


class LimitedChoiceField(forms.ModelChoiceField):
    iterator = _LimitedIterator


class _UserChoice(forms.ModelChoiceField):
    def label_from_instance(self, user):
        return f"{user.get_username()} ({user.get_role_display()})"


class CaseCreateForm(forms.Form):
    title = forms.CharField(max_length=200, widget=forms.TextInput(attrs=INPUT))
    description = forms.CharField(max_length=5000, required=False, widget=forms.Textarea(attrs={**INPUT, "rows": 5}))
    priority = forms.TypedChoiceField(choices=InvestigationCase.Priority.choices, coerce=int, initial=InvestigationCase.Priority.MEDIUM,
                                      widget=forms.Select(attrs=INPUT))
    assigned_to = _UserChoice(queryset=None, required=False, empty_label="(unassigned)", widget=forms.Select(attrs=INPUT))

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["assigned_to"].queryset = services.assignable_users()

    def clean_title(self):
        value = self.cleaned_data["title"].strip()
        if not value:
            raise forms.ValidationError("Enter a title.")
        return value


class CaseDetailsForm(forms.Form):
    title = forms.CharField(max_length=200, widget=forms.TextInput(attrs=INPUT))
    description = forms.CharField(max_length=5000, required=False, widget=forms.Textarea(attrs={**INPUT, "rows": 5}))
    priority = forms.TypedChoiceField(choices=InvestigationCase.Priority.choices, coerce=int, widget=forms.Select(attrs=INPUT))

    def clean_title(self):
        value = self.cleaned_data["title"].strip()
        if not value:
            raise forms.ValidationError("Enter a title.")
        return value


class StatusForm(forms.Form):
    status = forms.ChoiceField(choices=InvestigationCase.Status.choices, widget=forms.Select(attrs=INPUT))
    resolution = forms.CharField(max_length=2000, required=False, widget=forms.Textarea(attrs={**INPUT, "rows": 2}),
                                 help_text="Required when closing the case.")


class AssignForm(forms.Form):
    assignee = _UserChoice(queryset=None, required=False, empty_label="(unassigned)", widget=forms.Select(attrs=INPUT))

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["assignee"].queryset = services.assignable_users()


class NoteForm(forms.Form):
    body = forms.CharField(max_length=2000, strip=True, widget=forms.Textarea(attrs={**INPUT, "rows": 3}), label="Add a note",
                           help_text="Notes are permanent. They cannot be edited or deleted.")


class FindingForm(forms.Form):
    title = forms.CharField(max_length=200, strip=True, widget=forms.TextInput(attrs=INPUT))
    severity = forms.TypedChoiceField(choices=Severity.choices, coerce=int, initial=Severity.MEDIUM, widget=forms.Select(attrs=INPUT))
    description = forms.CharField(max_length=3000, required=False, widget=forms.Textarea(attrs={**INPUT, "rows": 3}))


class FindingStatusForm(forms.Form):
    status = forms.ChoiceField(choices=CaseFinding.Status.choices, widget=forms.Select(attrs=INPUT))


class RemediationForm(forms.Form):
    title = forms.CharField(max_length=200, strip=True, label="Recommendation", widget=forms.TextInput(attrs=INPUT))
    details = forms.CharField(max_length=3000, required=False, widget=forms.Textarea(attrs={**INPUT, "rows": 3}))
    finding = forms.ModelChoiceField(queryset=CaseFinding.objects.none(), required=False, empty_label="(not tied to a finding)", widget=forms.Select(attrs=INPUT))
    owner = _UserChoice(queryset=None, required=False, empty_label="(no owner)", widget=forms.Select(attrs=INPUT))
    due_date = forms.DateField(required=False, widget=forms.DateInput(attrs={**INPUT, "type": "date"}))

    def __init__(self, *args, case=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["owner"].queryset = services.assignable_users()
        if case is not None:
            self.fields["finding"].queryset = case.case_findings.all()


class RemediationStatusForm(forms.Form):
    status = forms.ChoiceField(choices=CaseRemediation.Status.choices, widget=forms.Select(attrs=INPUT))


class LinkForm(forms.Form):
    """Pick one saved item to link. Items already linked to the case are not offered."""

    def __init__(self, *args, kind: str, case: InvestigationCase, **kwargs):
        super().__init__(*args, **kwargs)
        if kind == "scan":
            qs, label = Scan.objects.filter(status=Scan.Status.COMPLETED).exclude(cases=case), lambda s: f"#{s.pk} {s.host} ({s.created_at:%Y-%m-%d %H:%M})"
        elif kind == "evidence":
            qs, label = EvidenceItem.objects.exclude(cases=case), lambda e: f"{e.evidence_id}: {e.original_filename}"
        else:
            qs, label = NetworkImport.objects.exclude(cases=case), lambda i: f"{i.import_id}: {i.original_filename}"
        field = LimitedChoiceField(queryset=qs, empty_label="Choose an item", widget=forms.Select(attrs=INPUT), label="Item")
        field.label_from_instance = label
        self.fields["item"] = field
