"""URL routes for the Unit Director administrative interface (IF-011)."""

from django.urls import path

from director import views

app_name = "director"

urlpatterns = [
    path("", views.director_dashboard_view, name="dashboard"),
]
