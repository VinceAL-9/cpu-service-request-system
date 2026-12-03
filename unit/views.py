"""HTTP views for the Unit Secretary/Supervisor user-class application (IF-002)."""

from django.contrib import messages
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.utils.cache import add_never_cache_headers
from django.views.decorators.http import require_GET, require_http_methods

from core.auth import (
    ACCESS_DENIED_MESSAGE,
    authenticate_unit_staff,
    login_user,
    record_denied_access,
    role_required,
)
from core.models import UserAccount
from core.responses import plain_text_response
from unit.forms import UnitStaffLoginForm
from unit.services import get_assigned_unit, list_unit_tasks


@require_http_methods(["GET", "POST"])
def unit_login_view(request: HttpRequest) -> HttpResponse:
    """Authenticate a unit-linked Unit Secretary or Supervisor."""
    existing_user: UserAccount | None = getattr(request, "user_account", None)
    if existing_user is not None:
        if existing_user.role == UserAccount.Role.UNIT_STAFF:
            return redirect("unit:dashboard")
        record_denied_access(
            user=existing_user,
            path=request.path,
            method=request.method or "GET",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    if request.method == "GET":
        response = render(
            request,
            "unit/login.html",
            {"form": UnitStaffLoginForm(), "error_message": ""},
            status=200,
        )
        add_never_cache_headers(response)
        return response

    form = UnitStaffLoginForm(request.POST)
    if form.is_valid():
        login_id = form.cleaned_data["login_id"]
        passcode = form.cleaned_data["passcode"]
    else:
        login_id = request.POST.get("login_id", "")
        passcode = request.POST.get("passcode", "")
    result = authenticate_unit_staff(
        login_id=login_id,
        passcode=passcode,
        path=request.path,
    )
    if result.authenticated and result.user is not None:
        login_user(request, result.user)
        messages.success(request, "Signed in successfully.")
        return redirect("unit:dashboard")

    status_code = 429 if result.error_code == "cooldown_active" else 401
    response = render(
        request,
        "unit/login.html",
        {
            "form": form,
            "error_message": result.message,
        },
        status=status_code,
    )
    if result.cooldown_remaining_seconds > 0:
        response["Retry-After"] = str(result.cooldown_remaining_seconds)
    add_never_cache_headers(response)
    return response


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
