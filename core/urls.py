"""Shared URL routing for entry-point authentication (home, login, logout)."""

from django.conf import settings
from django.urls import path

from core import preview, views

app_name = "core"

urlpatterns = [
    path("", views.home_view, name="home"),
    path("healthz/", views.healthz_view, name="healthz"),
    path("login/", views.login_view, name="login"),
    path("logout/", views.logout_view, name="logout"),
    path("account/passcode/", views.passcode_change_view, name="passcode_change"),
    path(
        "requests/<int:request_id>/delete/",
        views.service_request_delete_blocked_view,
        name="service_request_delete",
    ),
]

if settings.PREVIEW_MODE:
    urlpatterns += [
        path("preview/", preview.preview_home_view, name="preview"),
        path("preview/<slug:role>/", preview.preview_enter_view, name="preview_enter"),
    ]
