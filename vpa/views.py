"""HTTP views for the VPA user-class application (IF-001, FR-002, FR-004, BR-01)."""

from django.contrib import messages
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.utils.cache import add_never_cache_headers
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from core.auth import (
    ACCESS_DENIED_MESSAGE,
    login_user,
    record_denied_access,
    role_required,
)
from core.models import UserAccount
from core.responses import plain_text_response
from vpa.forms import (
    RequesterRejectionForm,
    UnitRegistrationForm,
    VPALoginForm,
    OverBudgetDeclineForm,
)
from vpa.services import (
    INVALID_VALUES_MESSAGE,
    UNIT_ALREADY_EXISTS_MESSAGE,
    OvertimeDecisionError,
    RequesterApprovalError,
    RequesterRejectionError,
    UnitRegistrationError,
    approve_requester_registration,
    authenticate_vpa_passcode,
    get_vpa_approvals_queue,
    handle_overtime_decision,
    list_held_requests,
    list_registered_units,
    register_unit,
    reject_requester_registration,
    OverBudgetApprovalError,
    approve_over_budget_request,
    list_over_budget_requests_for_vpa,
    OverBudgetDeclineError,
    decline_over_budget_request,
)


@require_http_methods(["GET", "POST"])
def vpa_login_view(request: HttpRequest) -> HttpResponse:
    """Authenticate the VPA with a preset 20-character passcode and 5-second cooldown (AS-09, DR-081)."""
    existing_user: UserAccount | None = getattr(request, "user_account", None)
    if existing_user is not None:
        if existing_user.role == UserAccount.Role.VPA:
            return redirect("vpa:dashboard")
        record_denied_access(
            user=existing_user,
            path=request.path,
            method=request.method or "GET",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    if request.method == "GET":
        response = render(request, "vpa/login.html", {"error_message": ""}, status=200)
        add_never_cache_headers(response)
        return response

    form = VPALoginForm(request.POST)
    if not form.is_valid():
        response = render(
            request,
            "vpa/login.html",
            {"error_message": "Invalid login request."},
            status=400,
        )
        add_never_cache_headers(response)
        return response

    result = authenticate_vpa_passcode(
        passcode=form.cleaned_data.get("passcode", ""),
        login_id=form.cleaned_data.get("login_id") or None,
        path=request.path,
    )
    if result.authenticated and result.user is not None:
        login_user(request, result.user)
        return redirect("vpa:dashboard")

    status_code = 429 if result.error_code == "cooldown_active" else 401
    response = render(
        request,
        "vpa/login.html",
        {"error_message": result.message},
        status=status_code,
    )
    if result.cooldown_remaining_seconds > 0:
        response["Retry-After"] = str(result.cooldown_remaining_seconds)
    add_never_cache_headers(response)
    return response


def _wants_approvals_return(request: HttpRequest) -> bool:
    """Return True only when the form explicitly requests returning to the Approvals Screen."""
    return request.POST.get("next") == "approvals"


def _render_vpa_dashboard(
    request: HttpRequest,
    *,
    user: UserAccount,
    error_message: str = "",
    status: int = 200,
) -> HttpResponse:
    queue = get_vpa_approvals_queue()
    response = render(
        request,
        "vpa/dashboard.html",
        {
            "interface_id": "IF-001",
            "user_account": user,
            "units": list_registered_units(),
            "pending_requesters": queue.pending_requesters,
            "held_requests": list_held_requests(),
            "over_budget_requests": queue.over_budget_requests,
            "overtime_tasks": queue.overtime_tasks,
            "pending_approvals_count": queue.total_count,
            "error_message": error_message,
        },
        status=status,
    )
    add_never_cache_headers(response)
    return response


def _render_vpa_approvals(
    request: HttpRequest,
    *,
    user: UserAccount,
    error_message: str = "",
    status: int = 200,
) -> HttpResponse:
    queue = get_vpa_approvals_queue()
    response = render(
        request,
        "vpa/approvals.html",
        {
            "interface_id": "IF-001",
            "user_account": user,
            "over_budget_requests": queue.over_budget_requests,
            "overtime_tasks": queue.overtime_tasks,
            "pending_requesters": queue.pending_requesters,
            "pending_approvals_count": queue.total_count,
            "approvals_empty": queue.is_empty,
            "error_message": error_message,
            "over_budget_requests": list_over_budget_requests_for_vpa(),
        },
        status=status,
    )
    add_never_cache_headers(response)
    return response


@require_GET
@role_required(UserAccount.Role.VPA)
def vpa_dashboard_view(request: HttpRequest) -> HttpResponse:
    """IF-001: VPA role landing screen showing registered units and pending requester registrations."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    return _render_vpa_dashboard(request, user=user)


@require_GET
@role_required(UserAccount.Role.VPA)
def vpa_approvals_view(request: HttpRequest) -> HttpResponse:
    """IF-001 / FR-008 / CR-046: VPA Approvals Screen listing over-budget, overtime, and registration approvals."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    return _render_vpa_approvals(request, user=user)


def _overtime_decision_view(
    request: HttpRequest,
    task_id: int,
    decision: str,
) -> HttpResponse:
    vpa_user: UserAccount = request.user_account  # type: ignore[attr-defined]
    return_to_approvals = _wants_approvals_return(request)
    try:
        task = handle_overtime_decision(
            vpa_user=vpa_user,
            task_id=task_id,
            decision=decision,
        )
    except OvertimeDecisionError as exc:
        status_map = {
            "not_found": 404,
            "invalid_state": 409,
            "invalid_decision": 400,
            "invalid_actor": 403,
            "save_failed": 500,
        }
        renderer = _render_vpa_approvals if return_to_approvals else _render_vpa_dashboard
        return renderer(
            request,
            user=vpa_user,
            error_message=exc.message,
            status=status_map.get(exc.error_code, 500),
        )

    messages.success(
        request,
        f"Overtime for Task #{task.task_id} is now {task.overtime_status}.",
    )
    return redirect("vpa:approvals" if return_to_approvals else "vpa:dashboard")


@require_POST
@role_required(UserAccount.Role.VPA)
def over_budget_approve_view(request: HttpRequest, request_id: int) -> HttpResponse:
    """IF-001 / FR-005 / UC-04: Approve a forwarded over-budget request-task."""
    vpa_user: UserAccount = request.user_account
    try:
        service_request, task = approve_over_budget_request(
            vpa_user=vpa_user,
            request_id=request_id,
        )
    except OverBudgetApprovalError as exc:
        status_map = {
            "not_found": 404,
            "invalid_state": 409,
            "invalid_actor": 403,
            "save_failed": 500,
        }
        return _render_vpa_dashboard(
            request,
            user=vpa_user,
            error_message=exc.message,
            status=status_map.get(exc.error_code, 500),
        )

    messages.success(
        request,
        f"{service_request.request_number} (Task #{task.task_id}) approved and released as Pending.",
    )
    return redirect("vpa:dashboard")


@require_POST
@role_required(UserAccount.Role.VPA)
def over_budget_decline_view(request: HttpRequest, request_id: int) -> HttpResponse:
    """IF-001 / FR-003 / UC-04: Decline a forwarded over-budget request-task with a mandatory reason."""
    vpa_user: UserAccount = request.user_account
    form = OverBudgetDeclineForm(request.POST)
    form.is_valid()
    decline_reason: str = form.cleaned_data.get("decline_reason", "")

    try:
        service_request, task = decline_over_budget_request(
            vpa_user=vpa_user,
            request_id=request_id,
            decline_reason=decline_reason,
        )
    except OverBudgetDeclineError as exc:
        status_map = {
            "reason_required": 400,
            "reason_too_long": 400,
            "invalid_actor": 403,
            "not_found": 404,
            "invalid_state": 409,
            "save_failed": 500,
        }
        return _render_vpa_dashboard(
            request,
            user=vpa_user,
            error_message=exc.message,
            status=status_map.get(exc.error_code, 500),
        )

    messages.success(
        request,
        f"{service_request.request_number} (Task #{task.task_id}) declined and discarded.",
    )
    return redirect("vpa:dashboard")


@require_POST
@role_required(UserAccount.Role.VPA)
def overtime_approve_view(request: HttpRequest, task_id: int) -> HttpResponse:
    """Approve a task whose overtime status is Awaiting VPA (FR-045, FR-042)."""
    return _overtime_decision_view(request, task_id, "Approve")


@require_POST
@role_required(UserAccount.Role.VPA)
def overtime_decline_view(request: HttpRequest, task_id: int) -> HttpResponse:
    """Decline a task whose overtime status is Awaiting VPA (FR-045, FR-042)."""
    return _overtime_decision_view(request, task_id, "Decline")


@require_POST
@role_required(UserAccount.Role.VPA)
def requester_approve_view(request: HttpRequest, user_id: int) -> HttpResponse:
    """IF-001 / FR-009 / UC-09: Approve a PENDING requester registration and set status to ACTIVE."""
    vpa_user: UserAccount = request.user_account  # type: ignore[attr-defined]
    return_to_approvals = _wants_approvals_return(request)
    try:
        requester = approve_requester_registration(
            vpa_user=vpa_user,
            requester_id=user_id,
        )
    except RequesterApprovalError as exc:
        status_map = {
            "not_found": 404,
            "invalid_state": 409,
            "save_failed": 500,
        }
        status_code = status_map.get(exc.error_code, 500)
        renderer = _render_vpa_approvals if return_to_approvals else _render_vpa_dashboard
        return renderer(
            request,
            user=vpa_user,
            error_message=exc.message,
            status=status_code,
        )

    messages.success(
        request,
        f"Requester '{requester.full_name}' ({requester.login_id}) is now ACTIVE.",
    )
    return redirect("vpa:approvals" if return_to_approvals else "vpa:dashboard")


@require_POST
@role_required(UserAccount.Role.VPA)
def requester_reject_view(request: HttpRequest, user_id: int) -> HttpResponse:
    """IF-001 / FR-010 / UC-09: Reject a PENDING requester registration with mandatory reason."""
    vpa_user: UserAccount = request.user_account  # type: ignore[attr-defined]
    return_to_approvals = _wants_approvals_return(request)
    form = RequesterRejectionForm(request.POST)
    form.is_valid()
    rejection_reason: str = form.cleaned_data.get("rejection_reason", "")

    try:
        requester = reject_requester_registration(
            vpa_user=vpa_user,
            requester_id=user_id,
            rejection_reason=rejection_reason,
        )
    except RequesterRejectionError as exc:
        status_map = {
            "reason_required": 400,
            "reason_too_long": 400,
            "not_found": 404,
            "invalid_state": 409,
            "save_failed": 500,
        }
        status_code = status_map.get(exc.error_code, 500)
        renderer = _render_vpa_approvals if return_to_approvals else _render_vpa_dashboard
        return renderer(
            request,
            user=vpa_user,
            error_message=exc.message,
            status=status_code,
        )

    messages.success(
        request,
        f"Requester '{requester.full_name}' ({requester.login_id}) registration rejected.",
    )
    return redirect("vpa:approvals" if return_to_approvals else "vpa:dashboard")


@require_http_methods(["GET", "POST"])
@role_required(UserAccount.Role.VPA)
def unit_register_view(request: HttpRequest) -> HttpResponse:
    """IF-001 / FR-004 / BR-01: Register a new Service Unit (VPA-only)."""
    if request.method == "GET":
        response = render(
            request,
            "vpa/unit_register.html",
            {"form": UnitRegistrationForm(), "error_message": ""},
            status=200,
        )
        add_never_cache_headers(response)
        return response

    form = UnitRegistrationForm(request.POST)
    if not form.is_valid():
        is_duplicate = (
            form.error_code == "duplicate_unit"
            or UNIT_ALREADY_EXISTS_MESSAGE in form.errors.get("name", [])
        )
        error_message = (
            UNIT_ALREADY_EXISTS_MESSAGE if is_duplicate else INVALID_VALUES_MESSAGE
        )
        status_code = 409 if is_duplicate else 400
        response = render(
            request,
            "vpa/unit_register.html",
            {"form": form, "error_message": error_message},
            status=status_code,
        )
        add_never_cache_headers(response)
        return response

    try:
        unit = register_unit(
            name=form.cleaned_data["name"],
            supervisor=form.cleaned_data["supervisor"],
            secretary=form.cleaned_data["secretary"],
            budget_limit=form.cleaned_data["budget_limit"],
            request_form_details=form.cleaned_data["request_form_details"],
        )
    except UnitRegistrationError as exc:
        status_code = 409 if exc.error_code == "duplicate_unit" else 400
        response = render(
            request,
            "vpa/unit_register.html",
            {"form": form, "error_message": exc.message},
            status=status_code,
        )
        add_never_cache_headers(response)
        return response

    messages.success(request, f"Unit '{unit.name}' registered successfully.")
    return redirect("vpa:dashboard")
