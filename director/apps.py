"""Django app configuration for the Unit Director interface (IF-011)."""

from django.apps import AppConfig


class DirectorConfig(AppConfig):
    """Configuration for the Unit Director user-class application."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "director"
