from django.urls import path

from . import views

app_name = "registration"

urlpatterns = [
    path("register/", views.RegisterView.as_view(), name="register"),
    path("register/verify/", views.VerifyView.as_view(), name="verify"),
    path("register/resend/", views.ResendView.as_view(), name="resend"),
    path("register/activated/", views.ActivatedView.as_view(), name="activated"),
    path("users/<int:pk>/deactivate/", views.DeactivateUserView.as_view(), name="deactivate"),
]
