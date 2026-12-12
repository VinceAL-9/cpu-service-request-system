"""URL routing for the VPA user-class application (IF-001)."""

from django.urls import path

from vpa import views

app_name = "vpa"

urlpatterns = [
    path("", views.vpa_dashboard_view, name="dashboard"),
    path("login/", views.vpa_login_view, name="login"),
    path("approvals/", views.vpa_approvals_view, name="approvals"),
    path(
        "requests/<int:request_id>/approve/",
        views.over_budget_approve_view,
        name="over_budget_approve",
    ),
    path(
        "requests/<int:request_id>/decline/",
        views.over_budget_decline_view,
        name="over_budget_decline",
    ),
    path("units/register/", views.unit_register_view, name="unit_register"),
    path("units/<int:unit_id>/", views.vpa_unit_view, name="unit_view"),
    path(
        "overtime/<int:task_id>/approve/",
        views.overtime_approve_view,
        name="overtime_approve",
    ),
    path(
        "overtime/<int:task_id>/approve/",
        views.overtime_approve_view,
        name="overtime_task_approve",
    ),
    path(
        "overtime/<int:task_id>/decline/",
        views.overtime_decline_view,
        name="overtime_decline",
    ),
    path(
        "overtime/<int:task_id>/decline/",
        views.overtime_decline_view,
        name="overtime_task_decline",
    ),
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
