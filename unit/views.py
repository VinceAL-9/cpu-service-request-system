"""HTTP views for the Unit Secretary/Supervisor user-class application (IF-002)."""

from django.http import HttpRequest, HttpResponse
from django.shortcuts import render
from django.utils.cache import add_never_cache_headers
from django.views.decorators.http import require_GET

from core.auth import role_required
from core.models import UserAccount
from unit.services import (
    get_assigned_unit,
    group_unit_tasks,
    list_unit_incoming_requests,
    list_unit_tasks,
)


@require_GET
@role_required(UserAccount.Role.UNIT_STAFF)
def unit_dashboard_view(request: HttpRequest) -> HttpResponse:
    """IF-002 / FR-023 / FR-037: incoming requests and current tasks grouped by status."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    unit = get_assigned_unit(user)
    tasks = list(list_unit_tasks(user))  # evaluated once (NFR-001)
    request_groups = list_unit_incoming_requests(user)
    response = render(
        request,
        "unit/dashboard.html",
        {
            "interface_id": "IF-002",
            "user_account": user,
            "unit": unit,
            "tasks": tasks,
            "task_groups": group_unit_tasks(tasks),
            "request_groups": request_groups,
            "request_count": sum(len(group["requests"]) for group in request_groups),
        },
        status=200,
    )
    add_never_cache_headers(response)
    return response
