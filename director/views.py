"""HTTP views for the Unit Director administrative interface (IF-011)."""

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
from director.forms import DirectorLoginForm, RequesterRejectionForm
from director.services import (
    RequesterApprovalError,
    RequesterRejectionError,
    authenticate_director,
    director_approve_requester,
    director_reject_requester,
    list_director_escalated_approvals,
    list_director_pending_requesters,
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
    """Placeholder dashboard for Unit Director (IF-011); expanded in Sprints 3–6."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    response = render(
        request,
        "director/dashboard.html",
        {"user_account": user},
        status=200,
    )
    add_never_cache_headers(response)
    return response


def _render_director_approvals(
    request: HttpRequest,
    *,
    user: UserAccount,
    error_message: str = "",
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
