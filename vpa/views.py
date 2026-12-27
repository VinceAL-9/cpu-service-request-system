"""HTTP views for the VPA administrative interface (IF-011, SRS v3.1)."""

from django.contrib import messages
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.utils.cache import add_never_cache_headers
from django.views.decorators.http import require_GET, require_http_methods, require_POST
from django.views.decorators.vary import vary_on_headers

from core.auth import (
    ACCESS_DENIED_MESSAGE,
    login_user,
    record_denied_access,
    role_required,
)
from core.models import UserAccount
from core.responses import is_htmx, plain_text_response
from vpa.forms import (
    EscalatedDeclineForm,
    RequesterRejectionForm,
    UnitRegistrationForm,
    VPALoginForm,
)
from vpa.services import (
    INVALID_VALUES_MESSAGE,
    UNIT_ALREADY_EXISTS_MESSAGE,
    EscalatedRequestError,
    RequesterApprovalError,
    RequesterRejectionError,
    UnitRegistrationError,
    approve_escalated_request,
    approve_requester_registration,
    authenticate_vpa_passcode,
    decline_escalated_request,
    get_vpa_unit_view_data,
    list_pending_requesters,
    list_registered_units,
    list_vpa_escalated_approvals,
    register_unit,
    reject_requester_registration,
)


@require_http_methods(["GET", "POST"])
def vpa_login_view(request: HttpRequest) -> HttpResponse:
    """Authenticate the VPA with Employee ID + dynamic passcode and 5s cooldown (FR-047, NFR-017)."""
    existing_user: UserAccount | None = getattr(request, "user_account", None)
    if existing_user is not None:
        if existing_user.role == UserAccount.Role.VPA:
            return redirect("vpa:dashboard")
        record_denied_access(user=existing_user, path=request.path, method=request.method or "GET")
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    if request.method == "GET":
        response = render(request, "vpa/login.html", {"form": VPALoginForm(), "error_message": ""}, status=200)
        add_never_cache_headers(response)
        return response

    form = VPALoginForm(request.POST)
    if not form.is_valid():
        response = render(
            request,
            "vpa/login.html",
            {"form": form, "error_message": "Please enter your Employee ID and passcode."},
            status=400,
        )
        add_never_cache_headers(response)
        return response

    result = authenticate_vpa_passcode(
        passcode=form.cleaned_data.get("passcode", ""),
        login_id=form.cleaned_data.get("login_id") or "",
        path=request.path,
    )
    if result.authenticated and result.user is not None:
        login_user(request, result.user)
        return redirect("vpa:dashboard")

    status_code = 429 if result.error_code == "cooldown_active" else 401
    response = render(
        request,
        "vpa/login.html",
        {"form": form, "error_message": result.message},
        status=status_code,
    )
    if result.cooldown_remaining_seconds > 0:
        response["Retry-After"] = str(result.cooldown_remaining_seconds)
    add_never_cache_headers(response)
    return response


def _vpa_dashboard_context(user: UserAccount, **extra: object) -> dict[str, object]:
    escalated_requests = list(list_vpa_escalated_approvals())
    pending_requesters = list(list_pending_requesters())
    return {
        "interface_id": "IF-011",
        "user_account": user,
        "units": list(list_registered_units()),
        "escalated_requests": escalated_requests,
        "pending_requesters": pending_requesters,
        "pending_approvals_count": len(escalated_requests),
        "total_pending_approvals": len(escalated_requests) + len(pending_requesters),
        "tally_mode": "dashboard",
        "error_message": "",
        "reject_error_user_id": None,
        "rejection_reason_value": "",
        **extra,
    }


@require_GET
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.VPA)
def vpa_dashboard_view(request: HttpRequest) -> HttpResponse:
    """IF-011: VPA landing dashboard."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    response = render(request, "vpa/dashboard.html", _vpa_dashboard_context(user), status=200)
    add_never_cache_headers(response)
    return response


@require_GET
@role_required(UserAccount.Role.VPA)
def vpa_unit_view(request: HttpRequest, unit_id: int) -> HttpResponse:
    """IF-011 / FR-051: PII-free VPA Unit Performance View."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    try:
        limit = max(1, min(int(request.GET.get("limit", 50)), 100))
    except (TypeError, ValueError):
        limit = 50
    try:
        offset = max(0, int(request.GET.get("offset", 0)))
    except (TypeError, ValueError):
        offset = 0

    unit_view_data = get_vpa_unit_view_data(unit_id, limit=limit, offset=offset)
    if unit_view_data is None:
        return plain_text_response("Service unit not found.", status=404, never_cache=True)

    response = render(
        request,
        "vpa/unit_view.html",
        {
            "interface_id": "IF-011",
            "user_account": user,
            "units": list_registered_units(),
            "page_limit": limit,
            "page_offset": offset,
            **unit_view_data,
        },
        status=200,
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
    escalated_requests = list(list_vpa_escalated_approvals())
    pending_requesters = list(list_pending_requesters())
    response = render(
        request,
        "vpa/approvals.html",
        {
            "interface_id": "IF-011",
            "user_account": user,
            "escalated_requests": escalated_requests,
            "pending_requesters": pending_requesters,
            "total_pending_approvals": len(escalated_requests) + len(pending_requesters),
            "tally_mode": "approvals",
            "error_message": error_message,
        },
        status=status,
    )
    add_never_cache_headers(response)
    return response


@require_GET
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.VPA)
def vpa_approvals_view(request: HttpRequest) -> HttpResponse:
    """IF-011 / FR-052: VPA Approvals screen for escalated requests and pending registrations."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    return _render_vpa_approvals(request, user=user)


@require_POST
@role_required(UserAccount.Role.VPA)
def escalated_approve_view(request: HttpRequest, request_id: int) -> HttpResponse:
    """IF-011 / FR-050: Approve a VPA-escalated FOR APPROVAL request-task."""
    vpa_user: UserAccount = request.user_account  # type: ignore[attr-defined]
    try:
        service_request, _ = approve_escalated_request(vpa_user=vpa_user, request_id=request_id)
    except EscalatedRequestError as exc:
        status_code = {"invalid_actor": 403, "not_found": 404, "invalid_state": 409}.get(exc.error_code, 500)
        return _render_vpa_approvals(request, user=vpa_user, error_message=exc.message, status=status_code)
    messages.success(request, f"{service_request.request_number} approved.")
    return redirect("vpa:approvals")


@require_POST
@role_required(UserAccount.Role.VPA)
def escalated_decline_view(request: HttpRequest, request_id: int) -> HttpResponse:
    """IF-011 / FR-048: Decline a VPA-escalated FOR APPROVAL request-task."""
    vpa_user: UserAccount = request.user_account  # type: ignore[attr-defined]
    form = EscalatedDeclineForm(request.POST)
    form.is_valid()
    try:
        service_request, _ = decline_escalated_request(
            vpa_user=vpa_user,
            request_id=request_id,
            decline_reason=form.cleaned_data.get("decline_reason", ""),
        )
    except EscalatedRequestError as exc:
        status_code = {
            "reason_required": 400,
            "reason_too_long": 400,
            "invalid_actor": 403,
            "not_found": 404,
            "invalid_state": 409,
        }.get(exc.error_code, 500)
        return _render_vpa_approvals(request, user=vpa_user, error_message=exc.message, status=status_code)
    messages.success(request, f"{service_request.request_number} declined.")
    return redirect("vpa:approvals")


@require_http_methods(["GET", "POST"])
@role_required(UserAccount.Role.VPA)
def unit_register_view(request: HttpRequest) -> HttpResponse:
    """IF-011 / FR-049: Register a new Service Unit (VPA only)."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    if request.method == "GET":
        response = render(
            request,
            "vpa/unit_register.html",
            {"interface_id": "IF-011", "user_account": user, "form": UnitRegistrationForm(), "error_message": ""},
            status=200,
        )
        add_never_cache_headers(response)
        return response

    form = UnitRegistrationForm(request.POST)
    if not form.is_valid():
        status_code = 409 if form.error_code == "duplicate_unit" else 400
        err_msg = UNIT_ALREADY_EXISTS_MESSAGE if form.error_code == "duplicate_unit" else INVALID_VALUES_MESSAGE
        response = render(
            request,
            "vpa/unit_register.html",
            {"interface_id": "IF-011", "user_account": user, "form": form, "error_message": err_msg},
            status=status_code,
        )
        add_never_cache_headers(response)
        return response

    try:
        unit = register_unit(
            vpa_user=user,
            name=form.cleaned_data["name"],
            supervision_group=form.cleaned_data["supervision_group"],
            supervisor=form.cleaned_data["supervisor"],
            secretary=form.cleaned_data.get("secretary"),
            request_form_details=form.cleaned_data["request_form_details"],
        )
    except UnitRegistrationError as exc:
        status_code = 409 if exc.error_code == "duplicate_unit" else 400
        response = render(
            request,
            "vpa/unit_register.html",
            {"interface_id": "IF-011", "user_account": user, "form": form, "error_message": exc.message},
            status=status_code,
        )
        add_never_cache_headers(response)
        return response

    messages.success(request, f"Registered unit {unit.name}.")
    return redirect("vpa:dashboard")


@require_POST
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.VPA)
def requester_approve_view(request: HttpRequest, user_id: int) -> HttpResponse:
    """IF-011 / FR-053: Approve a pending requester registration."""
    vpa_user: UserAccount = request.user_account  # type: ignore[attr-defined]
    try:
        requester = approve_requester_registration(vpa_user=vpa_user, user_id=user_id)
    except RequesterApprovalError as exc:
        status_code = {"invalid_actor": 403, "not_found": 404, "invalid_state": 409}.get(exc.error_code, 500)
        return _render_vpa_approvals(request, user=vpa_user, error_message=exc.message, status=status_code)
    messages.success(request, f"Approved requester {requester.login_id}.")
    return redirect("vpa:approvals")


@require_POST
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.VPA)
def requester_reject_view(request: HttpRequest, user_id: int) -> HttpResponse:
    """IF-011 / FR-054: Reject a pending requester registration with mandatory reason."""
    vpa_user: UserAccount = request.user_account  # type: ignore[attr-defined]
    form = RequesterRejectionForm(request.POST)
    form.is_valid()
    try:
        requester = reject_requester_registration(
            vpa_user=vpa_user,
            user_id=user_id,
            rejection_reason=form.cleaned_data.get("rejection_reason", ""),
        )
    except RequesterRejectionError as exc:
        status_code = {
            "reason_required": 400,
            "reason_too_long": 400,
            "invalid_actor": 403,
            "not_found": 404,
            "invalid_state": 409,
        }.get(exc.error_code, 500)
        return _render_vpa_approvals(request, user=vpa_user, error_message=exc.message, status=status_code)
    messages.success(request, f"Rejected requester {requester.login_id}.")
    return redirect("vpa:approvals")
