from __future__ import annotations

from django import forms

INPUT = {"class": "input"}


class CreateBackupForm(forms.Form):
    note = forms.CharField(max_length=200, required=False, widget=forms.TextInput(attrs=INPUT), label="Label (optional)",
                           help_text="For example: before upgrading.")


class UploadBackupForm(forms.Form):
    file = forms.FileField(label="Backup file (.sqlite3)", widget=forms.ClearableFileInput(attrs={**INPUT, "accept": ".sqlite3,.sqlite,.db"}))
    note = forms.CharField(max_length=200, required=False, widget=forms.TextInput(attrs=INPUT), label="Label (optional)")

    def clean_file(self):
        f = self.cleaned_data["file"]
        if not f.size:
            raise forms.ValidationError("The file is empty.")
        return f


class StageForm(forms.Form):
    confirm = forms.BooleanField(label="I understand this prepares a separate copy and does not change the live database.")


class DeleteForm(forms.Form):
    confirm_text = forms.CharField(max_length=10, label='Type DELETE to confirm')

    def clean_confirm_text(self):
        if self.cleaned_data["confirm_text"].strip() != "DELETE":
            raise forms.ValidationError("Type DELETE exactly to confirm.")
        return "DELETE"
