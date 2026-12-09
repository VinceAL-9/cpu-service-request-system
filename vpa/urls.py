"""URL routing for the VPA user-class application (IF-001)."""

from django.urls import path

from vpa import views

app_name = "vpa"

urlpatterns = [
    path("", views.vpa_dashboard_view, name="dashboard"),
    path("login/", views.vpa_login_view, name="login"),
    path("approvals/", views.vpa_approvals_view, name="approvals"),
    path("units/register/", views.unit_register_view, name="unit_register"),
    path(
        "requesters/<int:user_id>/approve/",
        views.requester_approve_view,
        name="requester_approve",
    ),
    path(
        "requesters/<int:user_id>/reject/",
        views.requester_reject_view,
        name="requester_reject",
    ),
]
