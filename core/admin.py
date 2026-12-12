"""Django Admin configuration enforcing ServiceRequest non-deletion (FR-041, BR-017)."""

from django.contrib import admin
from django.http import HttpRequest

from core.models import ServiceRequest


@admin.register(ServiceRequest)
class ServiceRequestAdmin(admin.ModelAdmin):
    """Disable all deletion actions on ServiceRequest in Django Admin."""

    def has_delete_permission(
        self,
        request: HttpRequest,
        obj: ServiceRequest | None = None,
    ) -> bool:
        return False

    def get_actions(self, request: HttpRequest) -> dict:
        actions = super().get_actions(request)
        actions.pop("delete_selected", None)
        return actions
