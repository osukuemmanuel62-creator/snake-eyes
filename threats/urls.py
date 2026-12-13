from django.urls import path

from . import views

app_name = "threats"

urlpatterns = [
    path("", views.ThreatListView.as_view(), name="list"),
    path("new/", views.ThreatCreateView.as_view(), name="create"),
    path("<int:pk>/", views.ThreatDetailView.as_view(), name="detail"),
    path("<int:pk>/details/", views.threat_details, name="details"),
    path("<int:pk>/status/", views.threat_status, name="status"),
    path("<int:pk>/owner/", views.threat_owner, name="owner"),
    path("<int:pk>/notes/", views.threat_note, name="note"),
    path("<int:pk>/assets/", views.threat_asset_add, name="asset_add"),
    path("<int:pk>/assets/<int:asset_pk>/remove/", views.threat_asset_remove, name="asset_remove"),
    path("<int:pk>/cases/link/", views.threat_case_link, name="case_link"),
    path("<int:pk>/cases/<int:case_pk>/unlink/", views.threat_case_unlink, name="case_unlink"),
]
