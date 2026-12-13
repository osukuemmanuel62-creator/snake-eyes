from django.contrib import admin

from .models import NetworkImport


@admin.register(NetworkImport)
class NetworkImportAdmin(admin.ModelAdmin):
    """Imports are analysis results: view only."""

    list_display = ("id", "kind", "original_filename", "created_at", "imported_by_label")
    list_filter = ("kind",)

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
