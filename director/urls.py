"""URL routes for the Unit Director administrative interface (IF-011)."""

from django.urls import path

from director import views

app_name = "director"

urlpatterns = [
    path("", views.director_dashboard_view, name="dashboard"),
    path("login/", views.director_login_view, name="login"),
    path("units/<int:unit_id>/", views.director_unit_view, name="unit_view"),
    path("triage/", views.director_triage_queue_view, name="triage_queue"),
    path(
        "triage/<int:request_id>/route/",
        views.director_triage_route_view,
        name="triage_route",
    ),
    path("other-units/", views.director_other_units_view, name="other_units"),
    path("approvals/", views.director_approvals_view, name="approvals"),
    path(
        "requests/<int:request_id>/approve/",
        views.director_escalated_approve_view,
        name="escalated_approve",
    ),
    path(
        "requests/<int:request_id>/decline/",
        views.director_escalated_decline_view,
        name="escalated_decline",
    ),
    path(
        "requests/<int:request_id>/escalate/",
        views.director_escalate_to_vpa_view,
        name="escalate_to_vpa",
    ),
    path(
        "requesters/<int:user_id>/approve/",
        views.director_requester_approve_view,
        name="requester_approve",
    ),
    path(
        "requesters/<int:user_id>/reject/",
        views.director_requester_reject_view,
        name="requester_reject",
    ),
]
