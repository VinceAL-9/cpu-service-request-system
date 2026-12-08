"""URL routing for the Crew user-class application."""

from django.urls import path

from crew import views

app_name = "crew"

urlpatterns = [
    path("", views.crew_dashboard_view, name="dashboard"),
    path("display/link/", views.create_task_display_link_view, name="create_task_display_link"),
    path("display/<str:token>/tasks/", views.task_display_data_view, name="task_display_data"),
    path("display/<str:token>/", views.task_display_view, name="task_display"),
    path("<int:crew_id>/", views.crew_detail_view, name="detail"),
]
