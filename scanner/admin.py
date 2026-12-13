from django.contrib import admin

from .models import AuthorizedTarget, Finding, Scan


@admin.register(AuthorizedTarget)
class AuthorizedTargetAdmin(admin.ModelAdmin):
    list_display = ("pattern", "description", "allow_lab", "is_active", "created_at")
    list_filter = ("is_active", "allow_lab")
    search_fields = ("pattern", "description")


class FindingInline(admin.TabularInline):
    model = Finding
    extra = 0
    can_delete = False
    fields = ("severity", "title", "subject")
    readonly_fields = fields

    def has_add_permission(self, request, obj=None):
        return False


@admin.register(Scan)
class ScanAdmin(admin.ModelAdmin):
    """Scan results are evidence-like: view only."""

    list_display = ("id", "host", "status", "http_status", "created_at", "requested_by_label")
    list_filter = ("status",)
    search_fields = ("host",)
    inlines = [FindingInline]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
