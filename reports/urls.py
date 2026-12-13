from django.urls import path

from . import views

app_name = "reports"

urlpatterns = [
    path("", views.HomeView.as_view(), name="home"),
    path("generate/posture/", views.generate_posture, name="generate_posture"),
    path("generate/audit/", views.generate_audit, name="generate_audit"),
    path("generate/case/", views.generate_case_from_form, name="generate_case_select"),
    path("generate/case/<int:pk>/", views.generate_case, name="generate_case"),
    path("<int:pk>/", views.report_view, name="view"),
    path("<int:pk>/download.pdf", views.download_pdf, name="download_pdf"),
    path("<int:pk>/download.html", views.download_html, name="download_html"),
    path("<int:pk>/download.json", views.download_json, name="download_json"),
]
