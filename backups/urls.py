from django.urls import path

from . import views

app_name = "backups"

urlpatterns = [
    path("", views.BackupListView.as_view(), name="list"),
    path("create/", views.create, name="create"),
    path("upload/", views.upload, name="upload"),
    path("<int:pk>/", views.BackupDetailView.as_view(), name="detail"),
    path("<int:pk>/verify/", views.verify, name="verify"),
    path("<int:pk>/prepare-restore/", views.stage, name="stage"),
    path("<int:pk>/delete/", views.delete, name="delete"),
    path("<int:pk>/download/", views.download, name="download"),
]
