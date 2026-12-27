"""URL routes for the Unit Director administrative interface (IF-011)."""

from django.urls import path

from director import views

app_name = "director"

urlpatterns = [
    path("", views.director_dashboard_view, name="dashboard"),
    path("login/", views.director_login_view, name="login"),
    path("approvals/", views.director_approvals_view, name="approvals"),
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
