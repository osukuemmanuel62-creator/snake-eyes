"""Root URL configuration for Snake Eyes."""

from django.conf import settings
from django.contrib import admin
from django.urls import include, path

urlpatterns = [
    path(settings.ADMIN_URL, admin.site.urls),
    path("accounts/", include("accounts.urls")),
    path("audit/", include("audit.urls")),
    path("scanner/", include("scanner.urls")),
    path("forensics/", include("forensics.urls")),
    path("network/", include("network_analysis.urls")),
    path("cases/", include("cases.urls")),
    path("reports/", include("reports.urls")),
    path("notifications/", include("notifications.urls")),
    path("threats/", include("threats.urls")),
    path("backups/", include("backups.urls")),
    path("search/", include("search.urls")),
    path("", include("core.urls")),
]

# Phase 7: public registration (adds /accounts/register/... and the administrator deactivate action).
urlpatterns += [path("accounts/", include("registration.urls"))]
