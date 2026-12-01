"""HTTP views for the Crew user-class application."""

from django.http import HttpRequest, HttpResponse
from django.views.decorators.http import require_GET

from core.auth import (
    ACCESS_DENIED_MESSAGE,
    record_denied_access,
    role_required,
)
from core.models import UserAccount
from core.responses import plain_text_response
from crew.forms import CrewFilterForm
from crew.services import (
    CrewAccessDeniedError,
    CrewNotFoundError,
    get_crew_member_for_actor,
    list_crew_for_actor,
)


@require_GET
@role_required(UserAccount.Role.UNIT_STAFF, UserAccount.Role.VPA)
def crew_dashboard_view(request: HttpRequest) -> HttpResponse:
    """List bounded crew roster records visible to the authenticated Unit staff or VPA."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    form = CrewFilterForm(request.GET)
    if not form.is_valid():
        return plain_text_response("Invalid crew query parameters.", status=400, never_cache=True)

    page = list_crew_for_actor(
        user,
        status=form.cleaned_data.get("status") or None,
        trade=form.cleaned_data.get("trade") or None,
        limit=form.cleaned_data.get("limit"),
        offset=form.cleaned_data.get("offset") or 0,
    )
    lines = [
        "Crew Roster",
        f"Role: {user.role}",
        f"Total: {page.total}",
        f"Limit: {page.limit}",
        f"Offset: {page.offset}",
    ]
    for member in page.items:
        lines.append(
            f"- {member.crew_id}: {member.full_name} | {member.trade} | "
            f"Level {member.maintenance_level} | {member.status} | {member.unit.name}"
        )
    return plain_text_response("\n".join(lines), status=200, never_cache=True)


@require_GET
@role_required(UserAccount.Role.UNIT_STAFF, UserAccount.Role.VPA)
def crew_detail_view(request: HttpRequest, crew_id: int) -> HttpResponse:
    """Inspect a single crew member with unit-level ownership enforcement."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    try:
        member = get_crew_member_for_actor(user, crew_id)
    except CrewNotFoundError:
        return plain_text_response("Crew member not found.", status=404, never_cache=True)
    except CrewAccessDeniedError:
        record_denied_access(
            user=user,
            path=request.path,
            method=request.method or "GET",
            reason=f"Cross-unit crew access denied for crew_id={crew_id}",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    lines = [
        f"Crew ID: {member.crew_id}",
        f"Name: {member.full_name}",
        f"Trade: {member.trade}",
        f"Maintenance Level: {member.maintenance_level}",
        f"Employment Type: {member.employment_type}",
        f"Plumbing Area: {member.plumbing_area}",
        f"Status: {member.status}",
        f"Unit: {member.unit.name}",
    ]
    return plain_text_response("\n".join(lines), status=200, never_cache=True)
