"""HTTP views for the VPA user-class application (IF-001, FR-002, FR-004, BR-01)."""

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
    OverBudgetDeclineForm,
    RequesterRejectionForm,
    UnitRegistrationForm,
    VPALoginForm,
)
from vpa.services import (
    INVALID_VALUES_MESSAGE,
    UNIT_ALREADY_EXISTS_MESSAGE,
    OverBudgetApprovalError,
    OverBudgetDeclineError,
    OvertimeDecisionError,
    RequesterApprovalError,
    RequesterRejectionError,
    UnitRegistrationError,
    approve_over_budget_request,
    approve_requester_registration,
    authenticate_vpa_passcode,
    decline_over_budget_request,
    get_vpa_unit_view_data,
    handle_overtime_decision,
    list_held_requests,
    list_over_budget_approvals,
    list_overtime_approvals,
    list_pending_requesters,
    list_registered_units,
    register_unit,
    reject_requester_registration,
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


def _resolve_vpa_surface(request: HttpRequest, default: str) -> str:
    """Resolve whether an HTMX mutation originated from the VPA dashboard or approvals screen."""
    explicit = (request.POST.get("surface") or request.GET.get("surface") or "").strip()
    if explicit in ("approvals", "dashboard"):
        return explicit
    current_url = request.headers.get("HX-Current-URL", "")
    if "/approvals/" in current_url:
        return "approvals"
    return default


def _vpa_tally_context(surface: str) -> dict[str, object]:
    """Build fresh queue counts and lists for VPA OOB tally and partial updates."""
    over_budget_requests = list(list_over_budget_approvals())
    overtime_tasks = list(list_overtime_approvals())
    pending_requesters = list(list_pending_requesters())
    ctx: dict[str, object] = {
        "over_budget_requests": over_budget_requests,
        "overtime_tasks": overtime_tasks,
        "pending_requesters": pending_requesters,
        "total_pending_approvals": (
            len(over_budget_requests) + len(overtime_tasks) + len(pending_requesters)
        ),
        "tally_mode": "approvals" if surface == "approvals" else "dashboard",
    }
    if surface == "dashboard":
        ctx["units"] = list(list_registered_units())
        ctx["held_requests"] = list(list_held_requests())
        ctx["pending_approvals_count"] = len(over_budget_requests) + len(overtime_tasks)
    return ctx


def _render_vpa_dashboard(
    request: HttpRequest,
    *,
    user: UserAccount,
    error_message: str = "",
    reject_error_user_id: int | None = None,
    rejection_reason_value: str = "",
    status: int = 200,
) -> HttpResponse:
    over_budget_requests = list(list_over_budget_approvals())
    overtime_tasks = list(list_overtime_approvals())
    response = render(
        request,
        "vpa/dashboard.html",
        {
            "interface_id": "IF-001",
            "user_account": user,
            "units": list(list_registered_units()),
            "pending_requesters": list(list_pending_requesters()),
            "held_requests": list(list_held_requests()),
            "over_budget_requests": over_budget_requests,
            "overtime_tasks": overtime_tasks,
            "pending_approvals_count": len(over_budget_requests) + len(overtime_tasks),
            "tally_mode": "dashboard",
            "error_message": error_message,
            "reject_error_user_id": reject_error_user_id,
            "rejection_reason_value": rejection_reason_value,
        },
        status=status,
    )
    add_never_cache_headers(response)
    return response


@require_GET
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.VPA)
def vpa_dashboard_view(request: HttpRequest) -> HttpResponse:
    """IF-001: VPA role landing screen showing registered units and pending requester registrations."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    return _render_vpa_dashboard(request, user=user)


@require_GET
@role_required(UserAccount.Role.VPA)
def vpa_unit_view(request: HttpRequest, unit_id: int) -> HttpResponse:
    """IF-001 / FR-007 / UC-07 / BR-002 / NFR-001: VPA Unit View listing requests and tasks by status and priority without PII."""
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
            "interface_id": "IF-001",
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
    decline_error_request_id: int | None = None,
    decline_reason_value: str = "",
    reject_error_user_id: int | None = None,
    rejection_reason_value: str = "",
    status: int = 200,
) -> HttpResponse:
    over_budget_requests = list(list_over_budget_approvals())
    overtime_tasks = list(list_overtime_approvals())
    pending_requesters = list(list_pending_requesters())
    response = render(
        request,
        "vpa/approvals.html",
        {
            "interface_id": "IF-001",
            "user_account": user,
            "over_budget_requests": over_budget_requests,
            "overtime_tasks": overtime_tasks,
            "pending_requesters": pending_requesters,
            "total_pending_approvals": (
                len(over_budget_requests)
                + len(overtime_tasks)
                + len(pending_requesters)
            ),
            "tally_mode": "approvals",
            "error_message": error_message,
            "decline_error_request_id": decline_error_request_id,
            "decline_reason_value": decline_reason_value,
            "reject_error_user_id": reject_error_user_id,
            "rejection_reason_value": rejection_reason_value,
        },
        status=status,
    )
    add_never_cache_headers(response)
    return response


@require_GET
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.VPA)
def vpa_approvals_view(request: HttpRequest) -> HttpResponse:
    """IF-001 / FR-008 / CR-046: VPA Approvals Screen listing over-budget requests, overtime tasks, and pending requester registrations."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    return _render_vpa_approvals(request, user=user)


@require_POST
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.VPA)
def over_budget_approve_view(request: HttpRequest, request_id: int) -> HttpResponse:
    """IF-001 / FR-005 / UC-04: Approve a forwarded over-budget request-task and release it to Pending."""
    vpa_user: UserAccount = request.user_account  # type: ignore[attr-defined]
    surface = _resolve_vpa_surface(request, "approvals")
    try:
        service_request, task = approve_over_budget_request(
            vpa_user=vpa_user,
            request_id=request_id,
        )
    except OverBudgetApprovalError as exc:
        status_map = {
            "invalid_actor": 403,
            "not_found": 404,
            "invalid_state": 409,
            "save_failed": 500,
        }
        status_code = status_map.get(exc.error_code, 500)
        if is_htmx(request):
            response = render(
                request,
                "vpa/partials/_over_budget_section.html",
                {
                    **_vpa_tally_context(surface),
                    "section_error": exc.message,
                    "oob_tally": True,
                    "oob_toast_message": exc.message,
                    "oob_toast_level": "error",
                },
                status=status_code,
            )
            add_never_cache_headers(response)
            return response
        return _render_vpa_approvals(
            request,
            user=vpa_user,
            error_message=exc.message,
            status=status_code,
        )

    success_msg = f"{service_request.request_number} (Task #{task.task_id}) approved and released to Pending."
    if is_htmx(request):
        response = render(
            request,
            "vpa/partials/_over_budget_section.html",
            {
                **_vpa_tally_context(surface),
                "oob_tally": True,
                "oob_toast_message": success_msg,
                "oob_toast_level": "success",
            },
            status=200,
        )
        add_never_cache_headers(response)
        return response

    messages.success(request, success_msg)
    return redirect("vpa:approvals")


@require_POST
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.VPA)
def over_budget_decline_view(request: HttpRequest, request_id: int) -> HttpResponse:
    """IF-001 / FR-003 / UC-04: Decline a forwarded over-budget request-task with mandatory reason."""
    vpa_user: UserAccount = request.user_account  # type: ignore[attr-defined]
    surface = _resolve_vpa_surface(request, "approvals")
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
        status_code = status_map.get(exc.error_code, 500)
        if is_htmx(request):
            response = render(
                request,
                "vpa/partials/_over_budget_section.html",
                {
                    **_vpa_tally_context(surface),
                    "section_error": exc.message,
                    "error_message": exc.message,
                    "decline_error_request_id": request_id,
                    "decline_reason_value": request.POST.get("decline_reason", ""),
                    "oob_tally": True,
                    "oob_toast_message": exc.message,
                    "oob_toast_level": "error",
                },
                status=status_code,
            )
            add_never_cache_headers(response)
            return response
        return _render_vpa_approvals(
            request,
            user=vpa_user,
            error_message=exc.message,
            decline_error_request_id=request_id,
            decline_reason_value=request.POST.get("decline_reason", ""),
            status=status_code,
        )

    success_msg = f"{service_request.request_number} (Task #{task.task_id}) declined and task discarded."
    if is_htmx(request):
        response = render(
            request,
            "vpa/partials/_over_budget_section.html",
            {
                **_vpa_tally_context(surface),
                "oob_tally": True,
                "oob_toast_message": success_msg,
                "oob_toast_level": "success",
            },
            status=200,
        )
        add_never_cache_headers(response)
        return response

    messages.success(request, success_msg)
    return redirect("vpa:approvals")


def _overtime_decision_view(
    request: HttpRequest,
    task_id: int,
    decision: str,
) -> HttpResponse:
    vpa_user: UserAccount = request.user_account  # type: ignore[attr-defined]
    surface = _resolve_vpa_surface(request, "dashboard")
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
        status_code = status_map.get(exc.error_code, 500)
        if is_htmx(request):
            response = render(
                request,
                "vpa/partials/_overtime_section.html",
                {
                    **_vpa_tally_context(surface),
                    "section_error": exc.message,
                    "oob_tally": True,
                    "oob_toast_message": exc.message,
                    "oob_toast_level": "error",
                },
                status=status_code,
            )
            add_never_cache_headers(response)
            return response
        return _render_vpa_dashboard(
            request,
            user=vpa_user,
            error_message=exc.message,
            status=status_code,
        )

    success_msg = f"Overtime for Task #{task.task_id} is now {task.overtime_status}."
    if is_htmx(request):
        response = render(
            request,
            "vpa/partials/_overtime_section.html",
            {
                **_vpa_tally_context(surface),
                "oob_tally": True,
                "oob_toast_message": success_msg,
                "oob_toast_level": "success",
            },
            status=200,
        )
        add_never_cache_headers(response)
        return response

    messages.success(request, success_msg)
    return redirect("vpa:dashboard")


@require_POST
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.VPA)
def overtime_approve_view(request: HttpRequest, task_id: int) -> HttpResponse:
    """Approve a task whose overtime status is Awaiting VPA (FR-045, FR-042)."""
    return _overtime_decision_view(request, task_id, "Approve")


@require_POST
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.VPA)
def overtime_decline_view(request: HttpRequest, task_id: int) -> HttpResponse:
    """Decline a task whose overtime status is Awaiting VPA (FR-045, FR-042)."""
    return _overtime_decision_view(request, task_id, "Decline")


@require_POST
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.VPA)
def requester_approve_view(request: HttpRequest, user_id: int) -> HttpResponse:
    """IF-001 / FR-009 / UC-09: Approve a PENDING requester registration and set status to ACTIVE."""
    vpa_user: UserAccount = request.user_account  # type: ignore[attr-defined]
    surface = _resolve_vpa_surface(request, "dashboard")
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
        if is_htmx(request):
            response = render(
                request,
                "vpa/partials/_pending_requesters_section.html",
                {
                    **_vpa_tally_context(surface),
                    "section_error": exc.message,
                    "oob_tally": True,
                    "oob_toast_message": exc.message,
                    "oob_toast_level": "error",
                },
                status=status_code,
            )
            add_never_cache_headers(response)
            return response
        return _render_vpa_dashboard(
            request,
            user=vpa_user,
            error_message=exc.message,
            status=status_code,
        )

    success_msg = f"Requester '{requester.full_name}' ({requester.login_id}) is now ACTIVE."
    if is_htmx(request):
        response = render(
            request,
            "vpa/partials/_pending_requesters_section.html",
            {
                **_vpa_tally_context(surface),
                "oob_tally": True,
                "oob_toast_message": success_msg,
                "oob_toast_level": "success",
            },
            status=200,
        )
        add_never_cache_headers(response)
        return response

    messages.success(request, success_msg)
    return redirect("vpa:dashboard")


@require_POST
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.VPA)
def requester_reject_view(request: HttpRequest, user_id: int) -> HttpResponse:
    """IF-001 / FR-010 / UC-09: Reject a PENDING requester registration with mandatory reason."""
    vpa_user: UserAccount = request.user_account  # type: ignore[attr-defined]
    surface = _resolve_vpa_surface(request, "dashboard")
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
        if is_htmx(request):
            response = render(
                request,
                "vpa/partials/_pending_requesters_section.html",
                {
                    **_vpa_tally_context(surface),
                    "section_error": exc.message,
                    "error_message": exc.message,
                    "reject_error_user_id": user_id,
                    "rejection_reason_value": request.POST.get("rejection_reason", ""),
                    "oob_tally": True,
                    "oob_toast_message": exc.message,
                    "oob_toast_level": "error",
                },
                status=status_code,
            )
            add_never_cache_headers(response)
            return response
        return _render_vpa_dashboard(
            request,
            user=vpa_user,
            error_message=exc.message,
            reject_error_user_id=user_id,
            rejection_reason_value=request.POST.get("rejection_reason", ""),
            status=status_code,
        )

    success_msg = f"Requester '{requester.full_name}' ({requester.login_id}) registration rejected."
    if is_htmx(request):
        response = render(
            request,
            "vpa/partials/_pending_requesters_section.html",
            {
                **_vpa_tally_context(surface),
                "oob_tally": True,
                "oob_toast_message": success_msg,
                "oob_toast_level": "success",
            },
            status=200,
        )
        add_never_cache_headers(response)
        return response

    messages.success(request, success_msg)
    return redirect("vpa:dashboard")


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
        error_message = UNIT_ALREADY_EXISTS_MESSAGE if is_duplicate else INVALID_VALUES_MESSAGE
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
