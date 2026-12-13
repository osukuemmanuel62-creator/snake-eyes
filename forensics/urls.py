from django.urls import path

from . import views

app_name = "forensics"

urlpatterns = [
    path("", views.UploadView.as_view(), name="upload"),
    path("vault/", views.VaultView.as_view(), name="vault"),
    path("vault/verify-all/", views.verify_all, name="verify_all"),
    path("vault/export/inventory.csv", views.export_inventory_csv, name="export_inventory_csv"),
    path("vault/export/inventory.json", views.export_inventory_json, name="export_inventory_json"),
    path("vault/export/integrity.html", views.export_integrity_html, name="export_integrity_html"),
    path("vault/export/integrity.json", views.export_integrity_json, name="export_integrity_json"),
    path("evidence/<int:pk>/", views.ItemDetailView.as_view(), name="item_detail"),
    path("evidence/<int:pk>/download/", views.item_download, name="item_download"),
    path("evidence/<int:pk>/verify/", views.item_verify, name="item_verify"),
    path("evidence/<int:pk>/note/", views.item_note, name="item_note"),
    path("evidence/<int:pk>/details/", views.item_details, name="item_details"),
    path("evidence/<int:pk>/report.html", views.item_report_html, name="item_report_html"),
    path("evidence/<int:pk>/report.json", views.item_report_json, name="item_report_json"),
]
