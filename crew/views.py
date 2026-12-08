"""HTTP views for the Crew user-class application."""

from django.conf import settings
from django.core import signing
from django.core.exceptions import ImproperlyConfigured
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.cache import add_never_cache_headers
from django.views.decorators.http import require_GET, require_POST

from core.auth import (
    ACCESS_DENIED_MESSAGE,
    record_denied_access,
    role_required,
)
from core.models import Unit, UserAccount
from core.responses import plain_text_response
from crew.forms import CrewFilterForm
from crew.services import (
    CrewAccessDeniedError,
    CrewNotFoundError,
    get_crew_member_for_actor,
    list_crew_for_actor,
    is_task_display_working_day,
    list_task_display_payload,
)

DISPLAY_TOKEN_SALT = "crew.task-display"


def _display_signing_key() -> str:
    key = getattr(settings, "FMS_DISPLAY_SIGNING_KEY", "")
    if not key:
        raise ImproperlyConfigured("FMS_DISPLAY_SIGNING_KEY must be configured to use the task display.")
    return key


def _set_display_security_headers(response: HttpResponse) -> HttpResponse:
    add_never_cache_headers(response)
    response["Referrer-Policy"] = "no-referrer"
    response["X-Robots-Tag"] = "noindex, nofollow"
    return response


@require_POST
@role_required(UserAccount.Role.UNIT_STAFF)
def create_task_display_link_view(request: HttpRequest) -> HttpResponse:
    """Create a time-limited, unit-scoped public display link."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    if user.unit_id is None:
        return plain_text_response("No unit is assigned to this account.", status=403, never_cache=True)

    token = signing.dumps(
        {"unit_id": user.unit_id},
        key=_display_signing_key(),
        salt=DISPLAY_TOKEN_SALT,
        compress=True,
    )
    display_url = reverse("crew:task_display", kwargs={"token": token})
    return redirect(display_url)


def _unit_for_display_token(token: str) -> Unit | None:
    try:
        payload = signing.loads(
            token,
            key=_display_signing_key(),
            salt=DISPLAY_TOKEN_SALT,
        )
    except signing.BadSignature:
        return None

    if not isinstance(payload, dict) or type(payload.get("unit_id")) is not int:
        return None
    return Unit.objects.filter(pk=payload["unit_id"]).first()


@require_GET
def task_display_view(request: HttpRequest, token: str) -> HttpResponse:
    """Render the public, read-only task monitor addressed by its unit's bearer token."""
    unit = _unit_for_display_token(token)
    if unit is None:
        return plain_text_response("Task display link is invalid.", status=404, never_cache=True)

    today = timezone.localdate()
    tasks = list_task_display_payload(unit.unit_id, today=today)
    response = render(
        request,
        "crew/task_display.html",
        {
            "unit": unit,
            "token": token,
            "tasks": tasks,
            "working_day": is_task_display_working_day(today),
            "updated_at": timezone.now().isoformat(),
        },
        status=200,
    )
    return _set_display_security_headers(response)


@require_GET
def task_display_data_view(request: HttpRequest, token: str) -> HttpResponse:
    """Return the latest display-safe task state for automatic monitor resync."""
    unit = _unit_for_display_token(token)
    if unit is None:
        return plain_text_response("Task display link is invalid.", status=404, never_cache=True)

    today = timezone.localdate()
    response = JsonResponse(
        {
            "tasks": list_task_display_payload(unit.unit_id, today=today),
            "working_day": is_task_display_working_day(today),
            "updated_at": timezone.now().isoformat(),
        },
        status=200,
    )
    return _set_display_security_headers(response)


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
