"""HTTP views for the Crew user-class application."""

from urllib.parse import urlencode

from django.conf import settings
from django.contrib import messages
from django.core import signing
from django.core.exceptions import ImproperlyConfigured
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.cache import add_never_cache_headers
from django.views.decorators.http import require_GET, require_POST, require_http_methods
from django.views.decorators.vary import vary_on_headers

from core.auth import (
    ACCESS_DENIED_MESSAGE,
    record_denied_access,
    role_required,
)
from core.models import Unit, UserAccount
from core.responses import is_htmx, plain_text_response
from crew.forms import CrewFilterForm, CrewMemberForm, CrewStatusToggleForm
from crew.services import (
    CrewAccessDeniedError,
    CrewManagementError,
    CrewNotFoundError,
    create_crew_member,
    get_crew_member_for_actor,
    is_task_display_working_day,
    list_crew_for_actor,
    list_task_display_payload,
    remove_crew_member,
    toggle_crew_status,
    update_crew_member,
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
    """Render the public, read-only task monitor addressed by its unit's bearer token (FR-039, FR-040)."""
    unit = _unit_for_display_token(token)
    if unit is None:
        return plain_text_response("Task display link is invalid.", status=404, never_cache=True)

    today = timezone.localdate()
    now = timezone.now()
    working_day = is_task_display_working_day(today)
    status_filter = (request.GET.get("status") or "").strip()
    crew_query = (request.GET.get("crew") or "").strip()
    has_active_filter = bool(status_filter or crew_query)

    all_tasks = list_task_display_payload(unit.unit_id, today=today, now=now)
    tasks = (
        list_task_display_payload(
            unit.unit_id,
            today=today,
            status=status_filter or None,
            crew_query=crew_query or None,
            now=now,
        )
        if has_active_filter
        else all_tasks
    )
    show_no_match = bool(working_day and has_active_filter and all_tasks and not tasks)

    response = render(
        request,
        "crew/task_display.html",
        {
            "unit": unit,
            "token": token,
            "tasks": tasks,
            "initial_tasks": all_tasks,
            "active_status": status_filter,
            "active_crew_query": crew_query,
            "show_no_match": show_no_match,
            "has_any_tasks": bool(all_tasks),
            "today": today.isoformat(),
            "working_day": working_day,
            "updated_at": now.isoformat(),
            "updated_at_dt": now,
        },
        status=200,
    )
    return _set_display_security_headers(response)


@require_GET
def task_display_data_view(request: HttpRequest, token: str) -> HttpResponse:
    """Return the latest display-safe task state for automatic monitor resync and fast filter/search (FR-039, FR-040, NFR-002)."""
    unit = _unit_for_display_token(token)
    if unit is None:
        return plain_text_response("Task display link is invalid.", status=404, never_cache=True)

    today = timezone.localdate()
    status_filter = request.GET.get("status") or None
    crew_query = request.GET.get("crew") or None
    response = JsonResponse(
        {
            "tasks": list_task_display_payload(
                unit.unit_id,
                today=today,
                status=status_filter,
                crew_query=crew_query,
            ),
            "working_day": is_task_display_working_day(today),
            "updated_at": timezone.now().isoformat(),
        },
        status=200,
    )
    return _set_display_security_headers(response)


def _roster_pagination_context(
    form: CrewFilterForm,
    page: object | None,
    previous_offset: int,
    next_offset: int,
) -> dict[str, str]:
    """Build URL-encoded pagination links and summary text for the crew roster."""
    if page is None:
        return {"prev_url": "", "next_url": "", "pagination_summary": ""}
    base_url = reverse("crew:dashboard")
    base_params = {
        "status": form.cleaned_data.get("status") or "",
        "limit": page.limit,  # type: ignore[attr-defined]
    }
    prev_url = (
        f"{base_url}?{urlencode({**base_params, 'offset': previous_offset})}"
        if page.offset > 0  # type: ignore[attr-defined]
        else ""
    )
    next_url = (
        f"{base_url}?{urlencode({**base_params, 'offset': next_offset})}"
        if next_offset < page.total  # type: ignore[attr-defined]
        else ""
    )
    return {
        "prev_url": prev_url,
        "next_url": next_url,
        "pagination_summary": f"Showing {len(page.items)} of {page.total} crew members",  # type: ignore[attr-defined]
    }


@require_GET
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.UNIT_STAFF)
def crew_dashboard_view(request: HttpRequest) -> HttpResponse:
    """List bounded crew roster records visible to the authenticated Unit staff."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    template_name = "crew/partials/_roster_region.html" if is_htmx(request) else "crew/roster.html"
    form = CrewFilterForm(request.GET)
    if not form.is_valid():
        response = render(
            request,
            template_name,
            {
                "user_account": user,
                "form": form,
                "page": None,
                "previous_offset": 0,
                "next_offset": 0,
                "prev_url": "",
                "next_url": "",
                "pagination_summary": "",
                "error_message": "Check the filters and pagination values, then try again.",
            },
            status=400,
        )
        add_never_cache_headers(response)
        return response

    page = list_crew_for_actor(
        user,
        status=form.cleaned_data.get("status") or None,
        limit=form.cleaned_data.get("limit"),
        offset=form.cleaned_data.get("offset") or 0,
    )
    previous_offset = max(page.offset - page.limit, 0)
    next_offset = page.offset + page.limit
    response = render(
        request,
        template_name,
        {
            "user_account": user,
            "form": form,
            "page": page,
            "previous_offset": previous_offset,
            "next_offset": next_offset,
            "error_message": "",
            **_roster_pagination_context(form, page, previous_offset, next_offset),
        },
        status=200,
    )
    add_never_cache_headers(response)
    return response


@require_GET
@role_required(UserAccount.Role.UNIT_STAFF)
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
        {"user_account": user, "member": member, "error_message": "", "open_tasks": ()},
        status=200,
    )
    add_never_cache_headers(response)
    return response


@require_http_methods(["GET", "POST"])
@role_required(UserAccount.Role.UNIT_STAFF)
def crew_create_view(request: HttpRequest) -> HttpResponse:
    """UC-11 / BR-004: Add a new crew member exclusively within the authenticated unit staff's unit."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    if user.unit_id is None:
        return plain_text_response("No unit is assigned to this account.", status=403, never_cache=True)

    if request.method == "GET":
        form = CrewMemberForm()
        response = render(
            request,
            "crew/form.html",
            {"user_account": user, "form": form, "member": None, "error_message": ""},
            status=200,
        )
        add_never_cache_headers(response)
        return response

    form = CrewMemberForm(request.POST)
    if not form.is_valid():
        form.apply_error_accessibility_attrs()
        response = render(
            request,
            "crew/form.html",
            {
                "interface_id": "IF-013",
                "user_account": user,
                "form": form,
                "member": None,
                "error_message": "Please correct the highlighted fields.",
            },
            status=400,
        )
        add_never_cache_headers(response)
        return response

    try:
        member = create_crew_member(
            actor=user,
            given_name=form.cleaned_data["given_name"],
            family_name=form.cleaned_data["family_name"],
            maintenance_level=form.cleaned_data["maintenance_level"],
            plumbing_area=form.cleaned_data["plumbing_area"],
        )
    except CrewAccessDeniedError:
        record_denied_access(
            user=user,
            path=request.path,
            method="POST",
            reason="Unauthorized crew creation attempt",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)
    except CrewManagementError as exc:
        for field_name, msg in exc.field_errors.items():
            form.add_error(field_name if field_name in form.fields else None, msg)
        status_code = 400 if exc.error_code == "validation_error" else 500
        response = render(
            request,
            "crew/form.html",
            {"user_account": user, "form": form, "member": None, "error_message": exc.message},
            status=status_code,
        )
        add_never_cache_headers(response)
        return response

    messages.success(request, f"Added crew member {member.full_name}.")
    return redirect("crew:detail", crew_id=member.crew_id)


@require_http_methods(["GET", "POST"])
@role_required(UserAccount.Role.UNIT_STAFF)
def crew_edit_view(request: HttpRequest, crew_id: int) -> HttpResponse:
    """UC-11 / BR-004: Edit a crew member exclusively within the authenticated unit staff's unit."""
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
            reason=f"Cross-unit crew edit denied for crew_id={crew_id}",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    if request.method == "GET":
        form = CrewMemberForm(
            initial={
                "given_name": member.given_name,
                "family_name": member.family_name,
                "maintenance_level": member.maintenance_level,
                "plumbing_area": member.plumbing_area,
                "status": member.status if member.status in ("Available", "On Leave") else "",
            }
        )
        response = render(
            request,
            "crew/form.html",
            {"user_account": user, "form": form, "member": member, "error_message": ""},
            status=200,
        )
        add_never_cache_headers(response)
        return response

    form = CrewMemberForm(request.POST)
    if not form.is_valid():
        form.apply_error_accessibility_attrs()
        response = render(
            request,
            "crew/form.html",
            {
                "interface_id": "IF-013",
                "user_account": user,
                "form": form,
                "member": member,
                "error_message": "Please correct the highlighted fields.",
            },
            status=400,
        )
        add_never_cache_headers(response)
        return response

    try:
        updated = update_crew_member(
            actor=user,
            crew_id=crew_id,
            given_name=form.cleaned_data["given_name"],
            family_name=form.cleaned_data["family_name"],
            maintenance_level=form.cleaned_data["maintenance_level"],
            plumbing_area=form.cleaned_data["plumbing_area"],
            status=form.cleaned_data.get("status") or None,
        )
    except CrewNotFoundError:
        return plain_text_response("Crew member not found.", status=404, never_cache=True)
    except CrewAccessDeniedError:
        record_denied_access(
            user=user,
            path=request.path,
            method="POST",
            reason=f"Cross-unit crew edit denied for crew_id={crew_id}",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)
    except CrewManagementError as exc:
        for field_name, msg in exc.field_errors.items():
            form.add_error(field_name if field_name in form.fields else None, msg)
        status_code = 400 if exc.error_code == "validation_error" else 500
        response = render(
            request,
            "crew/form.html",
            {"user_account": user, "form": form, "member": member, "error_message": exc.message},
            status=status_code,
        )
        add_never_cache_headers(response)
        return response

    messages.success(request, f"Updated crew member {updated.full_name}.")
    return redirect("crew:detail", crew_id=updated.crew_id)


@require_POST
@role_required(UserAccount.Role.UNIT_STAFF)
def crew_remove_view(request: HttpRequest, crew_id: int) -> HttpResponse:
    """UC-11 / BR-004 / TC-038: Remove a crew member in the actor's unit unless assigned to an open task."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    try:
        member = get_crew_member_for_actor(user, crew_id)
    except CrewNotFoundError:
        return plain_text_response("Crew member not found.", status=404, never_cache=True)
    except CrewAccessDeniedError:
        record_denied_access(
            user=user,
            path=request.path,
            method="POST",
            reason=f"Cross-unit crew removal denied for crew_id={crew_id}",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    try:
        removed_name = remove_crew_member(actor=user, crew_id=crew_id)
    except CrewNotFoundError:
        return plain_text_response("Crew member not found.", status=404, never_cache=True)
    except CrewAccessDeniedError:
        record_denied_access(
            user=user,
            path=request.path,
            method="POST",
            reason=f"Cross-unit crew removal denied for crew_id={crew_id}",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)
    except CrewManagementError as exc:
        status_code = (
            409
            if exc.error_code in ("assigned_to_open_task", "has_assignment_history")
            else 500
        )
        response = render(
            request,
            "crew/detail.html",
            {
                "user_account": user,
                "member": member,
                "error_message": exc.message,
                "open_tasks": exc.open_tasks,
            },
            status=status_code,
        )
        add_never_cache_headers(response)
        return response

    messages.success(request, f"Removed crew member {removed_name}.")
    return redirect("crew:dashboard")


@require_POST
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.UNIT_STAFF)
def crew_status_toggle_view(request: HttpRequest, crew_id: int) -> HttpResponse:
    """IF-013 / FR-065: Toggle a crew member between Available and On Leave."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    form = CrewStatusToggleForm(request.POST)
    surface = (request.POST.get("surface") or "detail").strip()

    if not form.is_valid():
        err_msg = next(
            (str(errs[0]) for errs in form.errors.values() if errs),
            "Status must be Available or On Leave.",
        )
        try:
            member = get_crew_member_for_actor(user, crew_id)
        except CrewNotFoundError:
            return plain_text_response("Crew member not found.", status=404, never_cache=True)
        except CrewAccessDeniedError:
            record_denied_access(
                user=user,
                path=request.path,
                method="POST",
                reason=f"Cross-unit crew status toggle denied for crew_id={crew_id}",
            )
            return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

        response = render(
            request,
            "crew/detail.html",
            {
                "interface_id": "IF-013",
                "user_account": user,
                "member": member,
                "error_message": err_msg,
                "open_tasks": (),
            },
            status=400,
        )
        add_never_cache_headers(response)
        return response

    try:
        updated = toggle_crew_status(
            actor=user,
            crew_id=crew_id,
            target_status=form.cleaned_data["status"],
        )
    except CrewNotFoundError:
        return plain_text_response("Crew member not found.", status=404, never_cache=True)
    except CrewAccessDeniedError:
        record_denied_access(
            user=user,
            path=request.path,
            method="POST",
            reason=f"Cross-unit crew status toggle denied for crew_id={crew_id}",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)
    except CrewManagementError as exc:
        return plain_text_response(exc.message, status=400, never_cache=True)

    shown_status = getattr(updated, "display_status", updated.status)
    toast_msg = f"{updated.full_name} is now {shown_status}."

    if is_htmx(request) and surface == "roster":
        filter_form = CrewFilterForm(request.GET)
        filter_form.is_valid()
        page = list_crew_for_actor(
            user,
            status=filter_form.cleaned_data.get("status") if filter_form.is_valid() else None,
            limit=filter_form.cleaned_data.get("limit") if filter_form.is_valid() else None,
            offset=(filter_form.cleaned_data.get("offset") or 0) if filter_form.is_valid() else 0,
        )
        previous_offset = max(page.offset - page.limit, 0)
        next_offset = page.offset + page.limit
        response = render(
            request,
            "crew/partials/_roster_region.html",
            {
                "interface_id": "IF-013",
                "user_account": user,
                "form": filter_form,
                "page": page,
                "previous_offset": previous_offset,
                "next_offset": next_offset,
                "error_message": "",
                "oob_toast_message": toast_msg,
                "oob_toast_level": "success",
                **_roster_pagination_context(filter_form, page, previous_offset, next_offset),
            },
            status=200,
        )
        add_never_cache_headers(response)
        return response

    messages.success(request, toast_msg)
    if surface == "roster":
        return redirect("crew:dashboard")
    return redirect("crew:detail", crew_id=updated.crew_id)
