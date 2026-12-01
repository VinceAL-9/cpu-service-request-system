"""Shared URL routing for entry-point authentication (home, login, logout)."""

from django.urls import path

from core import views

app_name = "core"

urlpatterns = [
    path("", views.home_view, name="home"),
    path("login/", views.login_view, name="login"),
    path("logout/", views.logout_view, name="logout"),
]
