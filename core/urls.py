"""URL routing for authentication and role-isolated interfaces (IF-001, IF-002, IF-003)."""

from django.urls import path

from core import views

app_name = "core"

urlpatterns = [
    path("", views.home_view, name="home"),
    path("login/", views.login_view, name="login"),
    path("logout/", views.logout_view, name="logout"),
    path("requester/", views.requester_dashboard_view, name="requester_dashboard"),
    path("unit/", views.unit_dashboard_view, name="unit_dashboard"),
    path("vpa/", views.vpa_dashboard_view, name="vpa_dashboard"),
]
