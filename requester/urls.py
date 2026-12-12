"""URL routing for the Requester user-class application (IF-003)."""

from django.urls import path

from core.views import service_request_delete_blocked_view
from requester import views

app_name = "requester"

urlpatterns = [
    path("", views.requester_dashboard_view, name="dashboard"),
    path("requests/new/", views.service_request_create_view, name="request_create"),
    path("requests/<int:request_id>/", views.service_request_detail_view, name="request_detail"),
    path("requests/<int:request_id>/delete/", service_request_delete_blocked_view, name="request_delete"),
    path("requests/<int:request_id>/confirm/", views.task_confirm_view, name="task_confirm"),
    path("requests/<int:request_id>/deny/", views.task_deny_view, name="task_deny"),
    path("login/", views.requester_login_view, name="login"),
    path("register/", views.requester_register_view, name="register"),
]
