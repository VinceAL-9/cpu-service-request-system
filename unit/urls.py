"""URL routing for the Unit Secretary/Supervisor user-class application (IF-002)."""

from django.urls import path

from unit import views

app_name = "unit"

urlpatterns = [
    path("login/", views.unit_login_view, name="login"),
    path("", views.unit_dashboard_view, name="dashboard"),
]
