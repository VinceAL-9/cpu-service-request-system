"""URL routing for the Unit Secretary/Supervisor user-class application (IF-002)."""

from django.urls import path

from unit import views

app_name = "unit"

urlpatterns = [
    path("login/", views.unit_login_view, name="login"),
    path("", views.unit_dashboard_view, name="dashboard"),
    path(
        "requests/phone/new/",
        views.phone_emergency_request_view,
        name="phone_request_encode",
    ),
    path(
        "requests/<int:request_id>/convert/",
        views.task_conversion_view,
        name="task_convert",
    ),
    path(
        "tasks/<int:task_id>/edit/",
        views.task_edit_view,
        name="task_edit",
    ),
    path(
        "tasks/<int:task_id>/escalate/",
        views.task_escalate_view,
        name="task_escalate",
    ),
    path(
        "tasks/<int:task_id>/reschedule/",
        views.task_reschedule_view,
        name="task_reschedule",
    ),
    path(
        "tasks/<int:task_id>/priority/",
        views.task_priority_override_view,
        name="task_priority_override",
    ),
    path(
        "tasks/<int:task_id>/assign/",
        views.task_assign_crew_view,
        name="task_assign_crew",
    ),
    path(
        "tasks/<int:task_id>/start/",
        views.task_start_view,
        name="task_start",
    ),
    path(
        "tasks/<int:task_id>/finish/",
        views.task_finish_view,
        name="task_finish",
    ),
    path(
        "tasks/<int:task_id>/tracking/",
        views.task_phase4_tracking_view,
        name="task_tracking",
    ),
]
