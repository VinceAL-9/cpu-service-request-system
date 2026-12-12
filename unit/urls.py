"""URL routing for the Unit Secretary/Supervisor user-class application (IF-002)."""

from django.urls import path

from unit import views

app_name = "unit"

urlpatterns = [
    path("login/", views.unit_login_view, name="login"),
    path("", views.unit_dashboard_view, name="dashboard"),
    path(
        "requests/phone-in/new/",
        views.phone_emergency_request_create_view,
        name="phone_request_create",
    ),
    path(
        "requests/<int:request_id>/convert/",
        views.task_conversion_view,
        name="task_convert",
    ),
    path(
        "tasks/<int:task_id>/reschedule/",
        views.task_reschedule_view,
        name="task_reschedule",
    ),
]
