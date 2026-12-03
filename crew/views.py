"""HTTP views for the Crew user-class application."""

from django.http import HttpRequest, HttpResponse
from django.shortcuts import render
from django.utils.cache import add_never_cache_headers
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
        response = render(
            request,
            "crew/roster.html",
            {
                "user_account": user,
                "form": form,
                "page": None,
                "previous_offset": 0,
                "next_offset": 0,
                "error_message": "Check the filters and pagination values, then try again.",
            },
            status=400,
        )
        add_never_cache_headers(response)
        return response

    page = list_crew_for_actor(
        user,
        status=form.cleaned_data.get("status") or None,
        trade=form.cleaned_data.get("trade") or None,
        limit=form.cleaned_data.get("limit"),
        offset=form.cleaned_data.get("offset") or 0,
    )
    response = render(
        request,
        "crew/roster.html",
        {
            "user_account": user,
            "form": form,
            "page": page,
            "previous_offset": max(page.offset - page.limit, 0),
            "next_offset": page.offset + page.limit,
            "error_message": "",
        },
        status=200,
    )
    add_never_cache_headers(response)
    return response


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

    response = render(
        request,
        "crew/detail.html",
        {"user_account": user, "member": member},
        status=200,
    )
    add_never_cache_headers(response)
    return response
