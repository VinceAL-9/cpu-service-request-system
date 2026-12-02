"""URL routing for the Requester user-class application (IF-003)."""

from django.urls import path

from requester import views

app_name = "requester"

urlpatterns = [
    path("", views.requester_dashboard_view, name="dashboard"),
    path("register/", views.requester_register_view, name="register"),
]
