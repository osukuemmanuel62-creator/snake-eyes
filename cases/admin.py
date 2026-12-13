from django.contrib import admin

from .models import InvestigationCase


@admin.register(InvestigationCase)
class InvestigationCaseAdmin(admin.ModelAdmin):
    """Cases are managed only in the application so every change is logged."""

    list_display = ("id", "title", "status", "priority", "assigned_to", "updated_at")
    list_filter = ("status", "priority")
    search_fields = ("title",)

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
