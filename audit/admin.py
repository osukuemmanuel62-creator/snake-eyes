from django.contrib import admin

from .models import AuditEvent


@admin.register(AuditEvent)
class AuditEventAdmin(admin.ModelAdmin):
    """Strictly read-only in the admin site."""

    list_display = ("timestamp", "action", "actor_label", "target", "ip_address")
    list_filter = ("action",)
    search_fields = ("actor_label", "target", "detail")

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
