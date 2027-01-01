"""HTTP views for the Unit Director administrative interface (IF-011, SRS v3.1)."""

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
from core.models import Unit, UserAccount
from core.responses import is_htmx, plain_text_response
from core.triage import SLA_PRIORITY_CHOICES, SLA_WORKING_DAY_WINDOW, unit_has_active_supervisor
from director.forms import (
    DirectorEscalateToVPAForm,
    DirectorLoginForm,
    EscalatedDeclineForm,
    Phase3TriageForm,
    RequesterRejectionForm,
)
from director.services import (
    DirectorEscalationError,
    EscalatedRequestError,
    RequesterApprovalError,
    RequesterRejectionError,
    TriageRoutingError,
    authenticate_director,
    director_approve_escalated,
    director_approve_requester,
    director_decline_escalated,
    director_reject_requester,
    escalate_to_vpa,
    get_director_monitoring_overview,
    get_director_unit_monitoring_data,
    list_director_escalated_approvals,
    list_director_pending_requesters,
    list_incoming_triage_requests,
    list_other_units_requests,
    list_triageable_units,
    triage_and_route_request,
)


@require_http_methods(["GET", "POST"])
def director_login_view(request: HttpRequest) -> HttpResponse:
    """Authenticate the Unit Director with Employee ID + dynamic passcode and 5s cooldown (FR-047, NFR-017)."""
    existing_user: UserAccount | None = getattr(request, "user_account", None)
    if existing_user is not None:
        if existing_user.role == UserAccount.Role.UNIT_DIRECTOR:
            return redirect("director:dashboard")
        record_denied_access(user=existing_user, path=request.path, method=request.method or "GET")
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    if request.method == "GET":
        response = render(
            request,
            "director/login.html",
            {"interface_id": "IF-011", "form": DirectorLoginForm(), "error_message": ""},
            status=200,
        )
        add_never_cache_headers(response)
        return response

    form = DirectorLoginForm(request.POST)
    if not form.is_valid():
        response = render(
            request,
            "director/login.html",
            {
                "interface_id": "IF-011",
                "form": form,
                "error_message": "Please enter your Employee ID and passcode.",
            },
            status=400,
        )
        add_never_cache_headers(response)
        return response

    result = authenticate_director(
        login_id=form.cleaned_data.get("login_id") or "",
        passcode=form.cleaned_data.get("passcode", ""),
        path=request.path,
    )
    if result.authenticated and result.user is not None:
        login_user(request, result.user)
        return redirect("director:dashboard")

    status_code = 429 if result.error_code == "cooldown_active" else 401
    response = render(
        request,
        "director/login.html",
        {"interface_id": "IF-011", "form": form, "error_message": result.message},
        status=status_code,
    )
    if result.cooldown_remaining_seconds > 0:
        response["Retry-After"] = str(result.cooldown_remaining_seconds)
    add_never_cache_headers(response)
    return response


@require_GET
@role_required(UserAccount.Role.UNIT_DIRECTOR, UserAccount.Role.VPA)
def director_dashboard_view(request: HttpRequest) -> HttpResponse:
    """IF-011 / FR-080: Zero-crew-PII Unit Director Monitoring Dashboard across supervised units + Other Units."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    overview = get_director_monitoring_overview()
    response = render(
        request,
        "director/dashboard.html",
        {
            "interface_id": "IF-011",
            "user_account": user,
            **overview,
        },
        status=200,
    )
    add_never_cache_headers(response)
    return response


@require_GET
@role_required(UserAccount.Role.UNIT_DIRECTOR, UserAccount.Role.VPA)
def director_unit_view(request: HttpRequest, unit_id: int) -> HttpResponse:
    """IF-011 / FR-080: Zero-crew-PII Unit Director drilldown performance view for a Service Unit."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    try:
        limit = max(1, min(int(request.GET.get("limit", 50)), 100))
    except (TypeError, ValueError):
        limit = 50
    try:
        offset = max(0, int(request.GET.get("offset", 0)))
    except (TypeError, ValueError):
        offset = 0

    unit_data = get_director_unit_monitoring_data(unit_id, limit=limit, offset=offset)
    if unit_data is None:
        return plain_text_response("Service unit not found.", status=404, never_cache=True)

    response = render(
        request,
        "director/unit_view.html",
        {
            "interface_id": "IF-011",
            "user_account": user,
            "page_limit": limit,
            "page_offset": offset,
            **unit_data,
        },
        status=200,
    )
    add_never_cache_headers(response)
    return response


def _build_unit_metadata(units: list[Unit]) -> dict[str, dict[str, object]]:
    meta: dict[str, dict[str, object]] = {}
    for unit in units:
        has_sup = unit_has_active_supervisor(unit)
        meta[str(unit.unit_id)] = {
            "name": unit.name,
            "supervision_group": unit.supervision_group,
            "has_supervisor": has_sup,
            "in_charge": unit.supervisor.full_name if has_sup and unit.supervisor else "",
        }
    return meta


def _render_triage_queue(
    request: HttpRequest,
    *,
    user: UserAccount,
    failed_request_id: int | None = None,
    failed_form: Phase3TriageForm | None = None,
    error_message: str = "",
    oob_toast_message: str = "",
    oob_toast_level: str = "success",
    status: int = 200,
) -> HttpResponse:
    triage_requests = list(list_incoming_triage_requests()[:50])
    units = list(list_triageable_units())
    rows = []
    for sr in triage_requests:
        if failed_request_id == sr.request_id and failed_form is not None:
            row_form = failed_form
        else:
            row_form = Phase3TriageForm(prefix_id=str(sr.request_id))
        rows.append({"request": sr, "form": row_form})

    context = {
        "interface_id": "IF-011",
        "user_account": user,
        "triage_rows": rows,
        "triage_count": len(rows),
        "units": units,
        "unit_metadata": _build_unit_metadata(units),
        "sla_windows": SLA_WORKING_DAY_WINDOW,
        "escalate_enabled": True,
        "failed_request_id": failed_request_id,
        "error_message": error_message,
        "oob_toast_message": oob_toast_message,
        "oob_toast_level": oob_toast_level,
    }
    template_name = (
        "director/partials/_triage_queue_region.html"
        if is_htmx(request)
        else "director/triage_queue.html"
    )
    response = render(request, template_name, context, status=status)
    add_never_cache_headers(response)
    return response


@require_GET
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.UNIT_DIRECTOR, UserAccount.Role.VPA)
def director_triage_queue_view(request: HttpRequest) -> HttpResponse:
    """IF-011 / FR-076: Phase 3 incoming triage queue for SUBMITTED service requests."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    return _render_triage_queue(request, user=user)


@require_POST
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.UNIT_DIRECTOR, UserAccount.Role.VPA)
def director_triage_route_view(request: HttpRequest, request_id: int) -> HttpResponse:
    """IF-011 / FR-076 / FR-077: Classify, calculate SLA targetCompletion, and route a SUBMITTED request."""
    actor: UserAccount = request.user_account  # type: ignore[attr-defined]
    form = Phase3TriageForm(request.POST, prefix_id=str(request_id))
    if not form.is_valid():
        form.apply_error_accessibility_attrs()
        first_err = next(
            (str(errs[0]) for errs in form.errors.values() if errs),
            "Please complete all required triage fields.",
        )
        return _render_triage_queue(
            request,
            user=actor,
            failed_request_id=request_id,
            failed_form=form,
            error_message=first_err,
            oob_toast_message=first_err if is_htmx(request) else "",
            oob_toast_level="error",
            status=400,
        )

    try:
        routed = triage_and_route_request(
            actor=actor,
            request_id=request_id,
            request_type=form.cleaned_data["request_type"],
            triage_category=form.cleaned_data["triage_category"],
            priority_level=form.cleaned_data["priority_level"],
            unit=form.cleaned_data["unit"],
            other_unit_contact=form.cleaned_data.get("other_unit_contact", ""),
        )
    except TriageRoutingError as exc:
        if exc.error_code == "not_found":
            return plain_text_response(exc.message, status=404, never_cache=True)
        for field_name, msg in exc.field_errors.items():
            form.add_error(field_name if field_name in form.fields else None, msg)
        form.apply_error_accessibility_attrs()
        status_code = {"invalid_actor": 403, "invalid_state": 409, "validation_error": 400}.get(exc.error_code, 500)
        return _render_triage_queue(
            request,
            user=actor,
            failed_request_id=request_id,
            failed_form=form,
            error_message=exc.message,
            oob_toast_message=exc.message if is_htmx(request) else "",
            oob_toast_level="error",
            status=status_code,
        )

    assert routed.unit is not None
    success_msg = f"Routed {routed.request_number} to {routed.unit.name} ({routed.triage_priority})."
    if is_htmx(request):
        return _render_triage_queue(
            request,
            user=actor,
            oob_toast_message=success_msg,
            oob_toast_level="success",
            status=200,
        )
    messages.success(request, success_msg)
    return redirect("director:triage_queue")


@require_GET
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.UNIT_DIRECTOR, UserAccount.Role.VPA)
def director_other_units_view(request: HttpRequest) -> HttpResponse:
    """IF-011 / FR-077: Dedicated Other Units tracking tab (expanded in Task 3.2)."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    raw_unit = (request.GET.get("unit") or "").strip()
    unit_filter = int(raw_unit) if raw_unit.isdigit() else None
    priority_filter = (request.GET.get("priority") or "").strip()
    requests_list = list(
        list_other_units_requests(unit_id=unit_filter, priority_level=priority_filter)[:50]
    )
    other_units = list(
        Unit.objects.filter(supervision_group=Unit.SupervisionGroup.OTHER_UNITS).order_by("name", "unit_id")
    )
    context = {
        "interface_id": "IF-011",
        "user_account": user,
        "other_requests": requests_list,
        "other_units": other_units,
        "active_unit_id": unit_filter,
        "active_priority": priority_filter,
        "priority_choices": SLA_PRIORITY_CHOICES,
    }
    template_name = (
        "director/partials/_other_units_table.html"
        if is_htmx(request)
        else "director/other_units.html"
    )
    response = render(request, template_name, context, status=200)
    add_never_cache_headers(response)
    return response


def _render_director_approvals(
    request: HttpRequest,
    *,
    user: UserAccount,
    error_message: str = "",
    decline_error_request_id: int | None = None,
    decline_reason_value: str = "",
    escalated_error_message: str = "",
    status: int = 200,
) -> HttpResponse:
    escalated_requests = list(list_director_escalated_approvals())
    pending_requesters = list(list_director_pending_requesters())
    response = render(
        request,
        "director/approvals.html",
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


def _render_director_escalated_tasks_partial(
    request: HttpRequest,
    *,
    user: UserAccount,
    escalated_section_error: str = "",
    escalated_error_message: str = "",
    decline_error_request_id: int | None = None,
    decline_reason_value: str = "",
    escalate_error_request_id: int | None = None,
    oob_toast_message: str = "",
    oob_toast_level: str = "success",
    status: int = 200,
) -> HttpResponse:
    escalated_requests = list(list_director_escalated_approvals())
    response = render(
        request,
        "core/partials/_escalated_tasks_section.html",
        {
            "interface_id": "IF-011",
            "user_account": user,
            "escalated_requests": escalated_requests,
            "escalated_approve_url_name": "director:escalated_approve",
            "escalated_decline_url_name": "director:escalated_decline",
            "escalate_url_name": "director:escalate_to_vpa",
            "include_vpa_tally": False,
            "tally_mode": "approvals",
            "escalated_section_error": escalated_section_error,
            "escalated_error_message": escalated_error_message,
            "decline_error_request_id": decline_error_request_id,
            "decline_reason_value": decline_reason_value,
            "escalate_error_request_id": escalate_error_request_id,
            "oob_toast_message": oob_toast_message,
            "oob_toast_level": oob_toast_level,
        },
        status=status,
    )
    add_never_cache_headers(response)
    return response


def _render_director_pending_requesters_partial(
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
    pending_requesters = list(list_director_pending_requesters())
    response = render(
        request,
        "core/partials/_pending_requesters_section.html",
        {
            "interface_id": "IF-011",
            "user_account": user,
            "pending_requesters": pending_requesters,
            "approve_url_name": "director:requester_approve",
            "reject_url_name": "director:requester_reject",
            "include_vpa_tally": False,
            "tally_mode": "approvals",
            "error_message": error_message,
            "section_error": section_error,
            "reject_error_user_id": reject_error_user_id,
            "rejection_reason_value": rejection_reason_value,
            "oob_toast_message": oob_toast_message,
            "oob_toast_level": oob_toast_level,
        },
        status=status,
    )
    add_never_cache_headers(response)
    return response


@require_GET
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.UNIT_DIRECTOR, UserAccount.Role.VPA)
def director_approvals_view(request: HttpRequest) -> HttpResponse:
    """IF-011 / FR-052: Unit Director Approvals screen for escalated requests and pending registrations."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    return _render_director_approvals(request, user=user)


@require_POST
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.UNIT_DIRECTOR, UserAccount.Role.VPA)
def director_escalated_approve_view(request: HttpRequest, request_id: int) -> HttpResponse:
    """IF-011 / FR-050: Approve a Director-escalated FOR APPROVAL request-task."""
    actor: UserAccount = request.user_account  # type: ignore[attr-defined]
    try:
        service_request, _ = director_approve_escalated(actor=actor, request_id=request_id)
    except EscalatedRequestError as exc:
        if exc.error_code == "not_found":
            return plain_text_response(exc.message, status=404, never_cache=True)
        status_code = {"invalid_actor": 403, "invalid_state": 409}.get(exc.error_code, 500)
        if is_htmx(request):
            return _render_director_escalated_tasks_partial(
                request,
                user=actor,
                escalated_section_error=exc.message,
                oob_toast_message=exc.message,
                oob_toast_level="error",
                status=status_code,
            )
        return _render_director_approvals(request, user=actor, error_message=exc.message, status=status_code)

    success_msg = f"{service_request.request_number} approved and released to Pending."
    if is_htmx(request):
        return _render_director_escalated_tasks_partial(
            request,
            user=actor,
            oob_toast_message=success_msg,
            oob_toast_level="success",
            status=200,
        )
    messages.success(request, success_msg)
    return redirect("director:approvals")


@require_POST
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.UNIT_DIRECTOR, UserAccount.Role.VPA)
def director_escalated_decline_view(request: HttpRequest, request_id: int) -> HttpResponse:
    """IF-011 / FR-048: Decline a Director-escalated FOR APPROVAL request-task with mandatory reason."""
    actor: UserAccount = request.user_account  # type: ignore[attr-defined]
    form = EscalatedDeclineForm(request.POST)
    form.is_valid()
    raw_reason = request.POST.get("decline_reason", "")
    try:
        service_request, _ = director_decline_escalated(
            actor=actor,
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
            return _render_director_escalated_tasks_partial(
                request,
                user=actor,
                escalated_section_error=exc.message,
                escalated_error_message=exc.message,
                decline_error_request_id=request_id,
                decline_reason_value=raw_reason,
                oob_toast_message=exc.message,
                oob_toast_level="error",
                status=status_code,
            )
        return _render_director_approvals(
            request,
            user=actor,
            error_message=exc.message,
            decline_error_request_id=request_id,
            decline_reason_value=raw_reason,
            escalated_error_message=exc.message,
            status=status_code,
        )

    success_msg = f"{service_request.request_number} declined."
    if is_htmx(request):
        return _render_director_escalated_tasks_partial(
            request,
            user=actor,
            oob_toast_message=success_msg,
            oob_toast_level="warning",
            status=200,
        )
    messages.success(request, success_msg)
    return redirect("director:approvals")


@require_POST
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.UNIT_DIRECTOR, UserAccount.Role.VPA)
def director_requester_approve_view(request: HttpRequest, user_id: int) -> HttpResponse:
    """IF-011 / FR-053: Approve a pending requester registration as Unit Director (or VPA)."""
    actor: UserAccount = request.user_account  # type: ignore[attr-defined]
    try:
        requester = director_approve_requester(actor=actor, user_id=user_id)
    except RequesterApprovalError as exc:
        status_code = {"invalid_actor": 403, "not_found": 404, "invalid_state": 409}.get(exc.error_code, 500)
        if is_htmx(request):
            return _render_director_pending_requesters_partial(
                request,
                user=actor,
                section_error=exc.message,
                oob_toast_message=exc.message,
                oob_toast_level="error",
                status=status_code,
            )
        return _render_director_approvals(request, user=actor, error_message=exc.message, status=status_code)

    success_msg = f"Approved requester {requester.login_id}."
    if is_htmx(request):
        return _render_director_pending_requesters_partial(
            request,
            user=actor,
            oob_toast_message=success_msg,
            oob_toast_level="success",
            status=200,
        )
    messages.success(request, success_msg)
    return redirect("director:approvals")


@require_POST
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.UNIT_DIRECTOR, UserAccount.Role.VPA)
def director_requester_reject_view(request: HttpRequest, user_id: int) -> HttpResponse:
    """IF-011 / FR-054: Reject a pending requester registration with mandatory reason."""
    actor: UserAccount = request.user_account  # type: ignore[attr-defined]
    form = RequesterRejectionForm(request.POST)
    form.is_valid()
    raw_reason = request.POST.get("rejection_reason", "")
    try:
        requester = director_reject_requester(
            actor=actor,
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
            return _render_director_pending_requesters_partial(
                request,
                user=actor,
                error_message=exc.message,
                section_error=exc.message,
                reject_error_user_id=user_id,
                rejection_reason_value=raw_reason,
                oob_toast_message=exc.message,
                oob_toast_level="error",
                status=status_code,
            )
        return _render_director_approvals(request, user=actor, error_message=exc.message, status=status_code)

    success_msg = f"Rejected requester {requester.login_id}."
    if is_htmx(request):
        return _render_director_pending_requesters_partial(
            request,
            user=actor,
            oob_toast_message=success_msg,
            oob_toast_level="warning",
            status=200,
        )
    messages.success(request, success_msg)
    return redirect("director:approvals")


@require_POST
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.UNIT_DIRECTOR, UserAccount.Role.VPA)
def director_escalate_to_vpa_view(request: HttpRequest, request_id: int) -> HttpResponse:
    """IF-011 / FR-078: Escalate a request or unit-escalated task to the VPA with mandatory note."""
    actor: UserAccount = request.user_account  # type: ignore[attr-defined]
    form = DirectorEscalateToVPAForm(request.POST)
    form.is_valid()
    surface = (request.POST.get("surface") or "triage").strip()

    try:
        sr, _ = escalate_to_vpa(
            actor=actor,
            request_id=request_id,
            escalation_note=form.cleaned_data.get("escalation_note", ""),
        )
    except DirectorEscalationError as exc:
        if exc.error_code == "not_found":
            return plain_text_response(exc.message, status=404, never_cache=True)
        status_code = {
            "reason_required": 400,
            "reason_too_long": 400,
            "invalid_actor": 403,
            "invalid_state": 409,
        }.get(exc.error_code, 500)
        if surface == "approvals":
            if is_htmx(request):
                return _render_director_escalated_tasks_partial(
                    request,
                    user=actor,
                    escalated_section_error=exc.message,
                    escalated_error_message=exc.message,
                    escalate_error_request_id=request_id,
                    oob_toast_message=exc.message,
                    oob_toast_level="error",
                    status=status_code,
                )
            return _render_director_approvals(request, user=actor, error_message=exc.message, status=status_code)
        return _render_triage_queue(
            request,
            user=actor,
            failed_request_id=request_id,
            error_message=exc.message,
            oob_toast_message=exc.message if is_htmx(request) else "",
            oob_toast_level="error",
            status=status_code,
        )

    success_msg = f"Escalated {sr.request_number} to the VPA for executive review."
    if surface == "approvals":
        if is_htmx(request):
            return _render_director_escalated_tasks_partial(
                request,
                user=actor,
                oob_toast_message=success_msg,
                oob_toast_level="warning",
                status=200,
            )
        messages.success(request, success_msg)
        return redirect("director:approvals")
    if is_htmx(request):
        return _render_triage_queue(
            request,
            user=actor,
            oob_toast_message=success_msg,
            oob_toast_level="warning",
            status=200,
        )
    messages.success(request, success_msg)
    return redirect("director:triage_queue")
