from django.contrib import admin

from .models import CustodyEvent, EvidenceItem, EvidenceNote


class ReadOnlyAdmin(admin.ModelAdmin):
    """Evidence records are managed only through the application, never edited here."""

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(EvidenceItem)
class EvidenceItemAdmin(ReadOnlyAdmin):
    list_display = ("id", "original_filename", "sha256", "integrity_status", "risk_level", "uploaded_at")
    list_filter = ("integrity_status", "risk_level", "extension_mismatch")
    search_fields = ("original_filename", "sha256", "case_reference")


@admin.register(CustodyEvent)
class CustodyEventAdmin(ReadOnlyAdmin):
    list_display = ("id", "evidence", "action", "actor_label", "timestamp")
    list_filter = ("action",)


@admin.register(EvidenceNote)
class EvidenceNoteAdmin(ReadOnlyAdmin):
    list_display = ("id", "evidence", "author_label", "created_at")
