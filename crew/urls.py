"""URL routing for the Crew user-class application."""

from django.urls import path

from crew import views

app_name = "crew"

urlpatterns = [
    path("", views.crew_dashboard_view, name="dashboard"),
    path("<int:crew_id>/", views.crew_detail_view, name="detail"),
]
