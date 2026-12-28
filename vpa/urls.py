"""URL routing for the VPA administrative interface (IF-011)."""

from django.urls import path

from vpa import views

app_name = "vpa"

urlpatterns = [
    path("", views.vpa_dashboard_view, name="dashboard"),
    path("login/", views.vpa_login_view, name="login"),
    path("approvals/", views.vpa_approvals_view, name="approvals"),
    path("override/<int:request_id>/", views.vpa_override_view, name="override"),
    path(
        "requests/<int:request_id>/approve/",
        views.escalated_approve_view,
        name="escalated_approve",
    ),
    path(
        "requests/<int:request_id>/decline/",
        views.escalated_decline_view,
        name="escalated_decline",
    ),
    path("units/register/", views.unit_register_view, name="unit_register"),
    path("units/<int:unit_id>/edit/", views.unit_edit_view, name="unit_edit"),
    path(
        "units/<int:unit_id>/toggle-active/",
        views.unit_toggle_active_view,
        name="unit_toggle_active",
    ),
    path("units/<int:unit_id>/", views.vpa_unit_view, name="unit_view"),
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
