from django.urls import path

from . import views

app_name = "cases"

urlpatterns = [
    path("", views.CaseListView.as_view(), name="list"),
    path("new/", views.CaseCreateView.as_view(), name="create"),
    path("timeline/", views.CaseTimelineView.as_view(), name="timeline"),
    path("<int:pk>/", views.CaseDetailView.as_view(), name="detail"),
    path("<int:pk>/details/", views.case_details, name="details"),
    path("<int:pk>/status/", views.case_status, name="status"),
    path("<int:pk>/assign/", views.case_assign, name="assign"),
    path("<int:pk>/notes/", views.case_note, name="note"),
    path("<int:pk>/findings/", views.case_finding_add, name="finding_add"),
    path("<int:pk>/findings/<int:finding_pk>/", views.case_finding_update, name="finding_update"),
    path("<int:pk>/remediation/", views.case_remediation_add, name="remediation_add"),
    path("<int:pk>/remediation/<int:item_pk>/", views.case_remediation_update, name="remediation_update"),
    path("<int:pk>/link/<str:kind>/", views.case_link, name="link"),
    path("<int:pk>/unlink/<str:kind>/<int:item_pk>/", views.case_unlink, name="unlink"),
]
