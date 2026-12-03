"""HTTP views for the Unit Secretary/Supervisor user-class application (IF-002)."""

from django.http import HttpRequest, HttpResponse
from django.shortcuts import render
from django.utils.cache import add_never_cache_headers
from django.views.decorators.http import require_GET

from core.auth import role_required
from core.models import UserAccount
from unit.services import get_assigned_unit, list_unit_tasks


@require_GET
@role_required(UserAccount.Role.UNIT_STAFF)
def unit_dashboard_view(request: HttpRequest) -> HttpResponse:
    """IF-002 / FR-037: Unit task dashboard with deterministic priority sorting."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    unit = get_assigned_unit(user)
    tasks = list_unit_tasks(user)
    response = render(
        request,
        "unit/dashboard.html",
        {
            "interface_id": "IF-002",
            "user_account": user,
            "unit": unit,
            "tasks": tasks,
        },
        status=200,
    )
    add_never_cache_headers(response)
    return response
