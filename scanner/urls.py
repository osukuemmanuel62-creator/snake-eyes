from django.urls import path

from . import views

app_name = "scanner"

urlpatterns = [
    path("", views.ScanNewView.as_view(), name="scan_new"),
    path("history/", views.ScanHistoryView.as_view(), name="history"),
    path("history/compare/", views.ScanCompareView.as_view(), name="compare"),
    path("scans/<int:pk>/", views.ScanDetailView.as_view(), name="scan_detail"),
    path("scans/<int:pk>/report.html", views.report_html, name="report_html"),
    path("scans/<int:pk>/report.json", views.report_json_view, name="report_json"),
    path("scans/<int:pk>/print/", views.report_print, name="report_print"),
    path("targets/", views.TargetListView.as_view(), name="target_list"),
    path("targets/new/", views.TargetCreateView.as_view(), name="target_create"),
    path("targets/<int:pk>/edit/", views.TargetUpdateView.as_view(), name="target_update"),
]
