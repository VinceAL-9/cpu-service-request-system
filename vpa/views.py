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
from core.models import ServiceRequest, Task, Unit, UserAccount
from core.responses import is_htmx, plain_text_response
from vpa.forms import (
    EscalatedDeclineForm,
    RequesterRejectionForm,
    UnitRegistrationForm,
    UnitUpdateForm,
    VPALoginForm,
    VPAOverrideForm,
)
from vpa.services import (
    INVALID_VALUES_MESSAGE,
    UNIT_ALREADY_EXISTS_MESSAGE,
    EscalatedRequestError,
    RequesterApprovalError,
    RequesterRejectionError,
    UnitRegistrationError,
    VPAOverrideError,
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
    set_unit_active_status,
    update_unit,
    vpa_override_decision,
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
    decline_error_request_id: int | None = None,
    decline_reason_value: str = "",
    escalated_error_message: str = "",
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
            "decline_error_request_id": decline_error_request_id,
            "decline_reason_value": decline_reason_value,
            "escalated_error_message": escalated_error_message,
        },
        status=status,
    )
    add_never_cache_headers(response)
    return response


def _render_vpa_escalated_tasks_partial(
    request: HttpRequest,
    *,
    user: UserAccount,
    escalated_section_error: str = "",
    escalated_error_message: str = "",
    decline_error_request_id: int | None = None,
    decline_reason_value: str = "",
    oob_toast_message: str = "",
    oob_toast_level: str = "success",
    status: int = 200,
) -> HttpResponse:
    escalated_requests = list(list_vpa_escalated_approvals())
    pending_requesters = list(list_pending_requesters())
    surface = (request.POST.get("surface") or "approvals").strip()
    response = render(
        request,
        "core/partials/_escalated_tasks_section.html",
        {
            "interface_id": "IF-011",
            "user_account": user,
            "units": list(list_registered_units()),
            "escalated_requests": escalated_requests,
            "pending_requesters": pending_requesters,
            "pending_approvals_count": len(escalated_requests),
            "total_pending_approvals": len(escalated_requests) + len(pending_requesters),
            "tally_mode": surface,
            "escalated_approve_url_name": "vpa:escalated_approve",
            "escalated_decline_url_name": "vpa:escalated_decline",
            "include_vpa_tally": True,
            "oob_tally": True,
            "escalated_section_error": escalated_section_error,
            "escalated_error_message": escalated_error_message,
            "decline_error_request_id": decline_error_request_id,
            "decline_reason_value": decline_reason_value,
            "oob_toast_message": oob_toast_message,
            "oob_toast_level": oob_toast_level,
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
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.VPA)
def escalated_approve_view(request: HttpRequest, request_id: int) -> HttpResponse:
    """IF-011 / FR-050: Approve a VPA-escalated FOR APPROVAL request-task."""
    vpa_user: UserAccount = request.user_account  # type: ignore[attr-defined]
    try:
        service_request, _ = approve_escalated_request(vpa_user=vpa_user, request_id=request_id)
    except EscalatedRequestError as exc:
        if exc.error_code == "not_found":
            return plain_text_response(exc.message, status=404, never_cache=True)
        status_code = {"invalid_actor": 403, "invalid_state": 409}.get(exc.error_code, 500)
        if is_htmx(request):
            return _render_vpa_escalated_tasks_partial(
                request,
                user=vpa_user,
                escalated_section_error=exc.message,
                oob_toast_message=exc.message,
                oob_toast_level="error",
                status=status_code,
            )
        return _render_vpa_approvals(request, user=vpa_user, error_message=exc.message, status=status_code)

    success_msg = f"{service_request.request_number} approved and released to Pending."
    if is_htmx(request):
        return _render_vpa_escalated_tasks_partial(
            request,
            user=vpa_user,
            oob_toast_message=success_msg,
            oob_toast_level="success",
            status=200,
        )
    messages.success(request, success_msg)
    return redirect("vpa:approvals")


@require_POST
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.VPA)
def escalated_decline_view(request: HttpRequest, request_id: int) -> HttpResponse:
    """IF-011 / FR-048: Decline a VPA-escalated FOR APPROVAL request-task."""
    vpa_user: UserAccount = request.user_account  # type: ignore[attr-defined]
    form = EscalatedDeclineForm(request.POST)
    form.is_valid()
    raw_reason = request.POST.get("decline_reason", "")
    try:
        service_request, _ = decline_escalated_request(
            vpa_user=vpa_user,
            request_id=request_id,
            decline_reason=form.cleaned_data.get("decline_reason", ""),
        )
    except EscalatedRequestError as exc:
        if exc.error_code == "not_found":
            return plain_text_response(exc.message, status=404, never_cache=True)
        status_code = {
            "reason_required": 400,
            "reason_too_long": 400,
            "invalid_actor": 403,
            "invalid_state": 409,
        }.get(exc.error_code, 500)
        if is_htmx(request):
            return _render_vpa_escalated_tasks_partial(
                request,
                user=vpa_user,
                escalated_section_error=exc.message,
                escalated_error_message=exc.message,
                decline_error_request_id=request_id,
                decline_reason_value=raw_reason,
                oob_toast_message=exc.message,
                oob_toast_level="error",
                status=status_code,
            )
        return _render_vpa_approvals(
            request,
            user=vpa_user,
            error_message=exc.message,
            decline_error_request_id=request_id,
            decline_reason_value=raw_reason,
            escalated_error_message=exc.message,
            status=status_code,
        )

    success_msg = f"{service_request.request_number} declined."
    if is_htmx(request):
        return _render_vpa_escalated_tasks_partial(
            request,
            user=vpa_user,
            oob_toast_message=success_msg,
            oob_toast_level="warning",
            status=200,
        )
    messages.success(request, success_msg)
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


@require_http_methods(["GET", "POST"])
@role_required(UserAccount.Role.VPA)
def unit_edit_view(request: HttpRequest, unit_id: int) -> HttpResponse:
    """IF-011 / FR-049: Edit an existing Service Unit (VPA only)."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    unit = Unit.objects.select_related("supervisor", "secretary").filter(unit_id=unit_id).first()
    if unit is None:
        return plain_text_response("Service unit not found.", status=404, never_cache=True)

    if request.method == "GET":
        form = UnitUpdateForm(
            unit_id=unit.unit_id,
            initial={
                "name": unit.name,
                "supervision_group": unit.supervision_group,
                "supervisor": unit.supervisor_id,
                "secretary": unit.secretary_id,
                "request_form_details": unit.request_form_details,
                "is_active": unit.is_active,
            },
        )
        response = render(
            request,
            "vpa/unit_edit.html",
            {"interface_id": "IF-011", "user_account": user, "unit": unit, "form": form, "error_message": ""},
            status=200,
        )
        add_never_cache_headers(response)
        return response

    form = UnitUpdateForm(request.POST, unit_id=unit.unit_id)
    if not form.is_valid():
        status_code = 409 if form.error_code == "duplicate_unit" else 400
        err_msg = UNIT_ALREADY_EXISTS_MESSAGE if form.error_code == "duplicate_unit" else INVALID_VALUES_MESSAGE
        response = render(
            request,
            "vpa/unit_edit.html",
            {"interface_id": "IF-011", "user_account": user, "unit": unit, "form": form, "error_message": err_msg},
            status=status_code,
        )
        add_never_cache_headers(response)
        return response

    try:
        updated = update_unit(
            vpa_user=user,
            unit_id=unit.unit_id,
            name=form.cleaned_data["name"],
            supervision_group=form.cleaned_data["supervision_group"],
            supervisor=form.cleaned_data["supervisor"],
            secretary=form.cleaned_data.get("secretary"),
            request_form_details=form.cleaned_data["request_form_details"],
            is_active=bool(form.cleaned_data.get("is_active", False)),
        )
    except UnitRegistrationError as exc:
        status_code = {"duplicate_unit": 409, "not_found": 404, "invalid_actor": 403}.get(exc.error_code, 400)
        response = render(
            request,
            "vpa/unit_edit.html",
            {"interface_id": "IF-011", "user_account": user, "unit": unit, "form": form, "error_message": exc.message},
            status=status_code,
        )
        add_never_cache_headers(response)
        return response

    messages.success(request, f"Updated unit {updated.name}.")
    return redirect("vpa:dashboard")


@require_POST
@role_required(UserAccount.Role.VPA)
def unit_toggle_active_view(request: HttpRequest, unit_id: int) -> HttpResponse:
    """IF-011 / FR-049: Soft-deactivate or reactivate a Service Unit (VPA only, never hard-delete)."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    raw_active = (request.POST.get("is_active") or "").strip().lower()
    target_active: bool | None
    if raw_active in ("true", "1", "yes"):
        target_active = True
    elif raw_active in ("false", "0", "no"):
        target_active = False
    else:
        target_active = None

    try:
        updated = set_unit_active_status(vpa_user=user, unit_id=unit_id, is_active=target_active)
    except UnitRegistrationError as exc:
        status_code = {"not_found": 404, "invalid_actor": 403}.get(exc.error_code, 400)
        return plain_text_response(exc.message, status=status_code, never_cache=True)

    state_label = "reactivated" if updated.is_active else "deactivated"
    messages.success(request, f"Unit {updated.name} {state_label}.")
    return redirect("vpa:dashboard")


def _render_vpa_pending_requesters_partial(
    request: HttpRequest,
    *,
    user: UserAccount,
    error_message: str = "",
    section_error: str = "",
    reject_error_user_id: int | None = None,
    rejection_reason_value: str = "",
    oob_toast_message: str = "",
    oob_toast_level: str = "success",
    status: int = 200,
) -> HttpResponse:
    escalated_requests = list(list_vpa_escalated_approvals())
    pending_requesters = list(list_pending_requesters())
    surface = (request.POST.get("surface") or "approvals").strip()
    response = render(
        request,
        "vpa/partials/_pending_requesters_section.html",
        {
            "interface_id": "IF-011",
            "user_account": user,
            "units": list(list_registered_units()),
            "escalated_requests": escalated_requests,
            "pending_requesters": pending_requesters,
            "pending_approvals_count": len(escalated_requests),
            "total_pending_approvals": len(escalated_requests) + len(pending_requesters),
            "tally_mode": surface,
            "error_message": error_message,
            "section_error": section_error,
            "reject_error_user_id": reject_error_user_id,
            "rejection_reason_value": rejection_reason_value,
            "oob_tally": True,
            "oob_toast_message": oob_toast_message,
            "oob_toast_level": oob_toast_level,
        },
        status=status,
    )
    add_never_cache_headers(response)
    return response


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
        if is_htmx(request):
            return _render_vpa_pending_requesters_partial(
                request,
                user=vpa_user,
                section_error=exc.message,
                oob_toast_message=exc.message,
                oob_toast_level="error",
                status=status_code,
            )
        return _render_vpa_approvals(request, user=vpa_user, error_message=exc.message, status=status_code)

    success_msg = f"Approved requester {requester.login_id}."
    if is_htmx(request):
        return _render_vpa_pending_requesters_partial(
            request,
            user=vpa_user,
            oob_toast_message=success_msg,
            oob_toast_level="success",
            status=200,
        )
    messages.success(request, success_msg)
    return redirect("vpa:approvals")


@require_POST
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.VPA)
def requester_reject_view(request: HttpRequest, user_id: int) -> HttpResponse:
    """IF-011 / FR-054: Reject a pending requester registration with mandatory reason."""
    vpa_user: UserAccount = request.user_account  # type: ignore[attr-defined]
    form = RequesterRejectionForm(request.POST)
    form.is_valid()
    raw_reason = request.POST.get("rejection_reason", "")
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
        if is_htmx(request):
            return _render_vpa_pending_requesters_partial(
                request,
                user=vpa_user,
                error_message=exc.message,
                section_error=exc.message,
                reject_error_user_id=user_id,
                rejection_reason_value=raw_reason,
                oob_toast_message=exc.message,
                oob_toast_level="error",
                status=status_code,
            )
        return _render_vpa_approvals(request, user=vpa_user, error_message=exc.message, status=status_code)

    success_msg = f"Rejected requester {requester.login_id}."
    if is_htmx(request):
        return _render_vpa_pending_requesters_partial(
            request,
            user=vpa_user,
            oob_toast_message=success_msg,
            oob_toast_level="warning",
            status=200,
        )
    messages.success(request, success_msg)
    return redirect("vpa:approvals")


@require_http_methods(["GET", "POST"])
@role_required(UserAccount.Role.VPA)
def vpa_override_view(request: HttpRequest, request_id: int) -> HttpResponse:
    """IF-011 / FR-079: VPA-only override of Unit Director routing, priority, or approval/decline decision."""
    vpa_user: UserAccount = request.user_account  # type: ignore[attr-defined]
    service_request = (
        ServiceRequest.objects.select_related("unit", "building", "office")
        .filter(request_id=request_id)
        .first()
    )
    if service_request is None:
        return plain_text_response("Service request not found.", status=404, never_cache=True)

    linked_task = Task.objects.filter(request_id=service_request.request_id).first()

    if request.method == "GET":
        form = VPAOverrideForm(
            initial={
                "unit": service_request.unit_id,
                "priority_level": service_request.triage_priority or (linked_task.priority_level if linked_task else ""),
                "request_type": service_request.request_type,
                "triage_category": service_request.triage_category,
                "other_unit_contact": service_request.other_unit_contact,
            }
        )
        response = render(
            request,
            "vpa/override.html",
            {
                "interface_id": "IF-011",
                "user_account": vpa_user,
                "service_request": service_request,
                "task": linked_task,
                "form": form,
                "error_message": "",
            },
            status=200,
        )
        add_never_cache_headers(response)
        return response

    form = VPAOverrideForm(request.POST)
    if not form.is_valid():
        form.apply_error_accessibility_attrs()
        first_err = next(
            (str(errs[0]) for errs in form.errors.values() if errs),
            "Please complete all required override fields.",
        )
        response = render(
            request,
            "vpa/override.html",
            {
                "interface_id": "IF-011",
                "user_account": vpa_user,
                "service_request": service_request,
                "task": linked_task,
                "form": form,
                "error_message": first_err,
            },
            status=400,
        )
        add_never_cache_headers(response)
        return response

    try:
        updated_sr, _ = vpa_override_decision(
            vpa_user=vpa_user,
            request_id=request_id,
            decision_action=form.cleaned_data["decision_action"],
            vpa_override_reason=form.cleaned_data["vpa_override_reason"],
            unit=form.cleaned_data.get("unit"),
            priority_level=form.cleaned_data.get("priority_level", ""),
            request_type=form.cleaned_data.get("request_type", ""),
            triage_category=form.cleaned_data.get("triage_category", ""),
            other_unit_contact=form.cleaned_data.get("other_unit_contact", ""),
            decline_reason=form.cleaned_data.get("decline_reason", ""),
        )
    except VPAOverrideError as exc:
        if exc.error_code == "not_found":
            return plain_text_response(exc.message, status=404, never_cache=True)
        for field_name, msg in exc.field_errors.items():
            form.add_error(field_name if field_name in form.fields else None, msg)
        form.apply_error_accessibility_attrs()
        status_code = 500 if exc.error_code == "save_failed" else (403 if exc.error_code == "invalid_actor" else 400)
        response = render(
            request,
            "vpa/override.html",
            {
                "interface_id": "IF-011",
                "user_account": vpa_user,
                "service_request": service_request,
                "task": linked_task,
                "form": form,
                "error_message": exc.message,
            },
            status=status_code,
        )
        add_never_cache_headers(response)
        return response

    messages.success(request, f"Applied VPA override to {updated_sr.request_number}.")
    if updated_sr.unit_id is not None:
        return redirect("vpa:unit_view", unit_id=updated_sr.unit_id)
    return redirect("vpa:approvals")
