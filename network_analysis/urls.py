from django.urls import path

from . import views

app_name = "network_analysis"

urlpatterns = [
    path("", views.HomeView.as_view(), name="home"),
    path("rules/", views.RulesView.as_view(), name="rules"),
    path("imports/<int:pk>/", views.ImportDetailView.as_view(), name="import_detail"),
    path("imports/<int:pk>/export.json", views.export_json, name="export_json"),
    path("imports/<int:pk>/export.csv", views.export_csv, name="export_csv"),
    path("imports/<int:pk>/report.html", views.export_html, name="export_html"),
    path("hosts/<int:pk>/", views.HostDetailView.as_view(), name="host_detail"),
]
