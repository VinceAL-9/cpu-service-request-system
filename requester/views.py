"""HTTP views for the Requester user-class application (IF-002 / IF-003, FR-011 to FR-014)."""

from django.contrib import messages
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.utils.cache import add_never_cache_headers
from django.views.decorators.http import require_GET, require_http_methods

from core.auth import (
    ACCESS_DENIED_MESSAGE,
    login_user,
    record_denied_access,
    role_required,
)
from core.models import UserAccount
from core.responses import plain_text_response
from requester.forms import RequesterLoginForm, RequesterRegistrationForm
from requester.services import (
    RequesterRegistrationError,
    authenticate_requester,
    list_requester_service_requests,
    register_requester,
)

_REGISTRATION_ERROR_STATUS_MAP: dict[str, int] = {
    "duplicate_faculty_id": 409,
    "student_excluded": 403,
    "approval_queue_failed": 500,
    "save_failed": 500,
}


def _first_form_error_message(form: RequesterRegistrationForm) -> str:
    """Return the first validation error message from form errors."""
    for field_errors in form.errors.values():
        if field_errors:
            return str(field_errors[0])
    return "Invalid registration submission."


def _render_register_page(
    request: HttpRequest,
    *,
    form: RequesterRegistrationForm,
    error_message: str = "",
    status: int = 200,
) -> HttpResponse:
    response = render(
        request,
        "requester/register.html",
        {
            "interface_id": "IF-002",
            "form": form,
            "error_message": error_message,
        },
        status=status,
    )
    add_never_cache_headers(response)
    return response


def _parse_positive_int(raw_value: str | None, default: int | None) -> int | None:
    """Parse a positive integer query parameter or return default."""
    if raw_value is None:
        return default
    try:
        parsed = int(raw_value)
    except (TypeError, ValueError):
        return default
    return parsed if parsed > 0 else default


@require_GET
@role_required(UserAccount.Role.REQUESTER)
def requester_dashboard_view(request: HttpRequest) -> HttpResponse:
    """IF-003 / FR-014: Requester role landing screen with submitted service request list."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    page = _parse_positive_int(request.GET.get("page"), 1) or 1
    page_size = _parse_positive_int(request.GET.get("page_size"), None)
    request_page = list_requester_service_requests(user, page=page, page_size=page_size)

    response = render(
        request,
        "requester/dashboard.html",
        {
            "interface_id": "IF-003",
            "user_account": user,
            "request_page": request_page,
            "service_requests": request_page.requests,
        },
        status=200,
    )
    add_never_cache_headers(response)
    return response


@require_http_methods(["GET", "POST"])
def requester_login_view(request: HttpRequest) -> HttpResponse:
    """IF-002 / FR-013 / UC-15: Authenticate an ACTIVE Requester with faculty ID and 15-character passcode."""
    existing_user: UserAccount | None = getattr(request, "user_account", None)
    if existing_user is not None:
        if existing_user.role == UserAccount.Role.REQUESTER:
            return redirect("requester:dashboard")
        record_denied_access(
            user=existing_user,
            path=request.path,
            method=request.method or "GET",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    if request.method == "GET":
        response = render(
            request,
            "requester/login.html",
            {
                "interface_id": "IF-002",
                "form": RequesterLoginForm(),
                "error_message": "",
            },
            status=200,
        )
        add_never_cache_headers(response)
        return response

    form = RequesterLoginForm(request.POST)
    if not form.is_valid():
        response = render(
            request,
            "requester/login.html",
            {
                "interface_id": "IF-002",
                "form": form,
                "error_message": "Invalid login request.",
            },
            status=400,
        )
        add_never_cache_headers(response)
        return response

    result = authenticate_requester(
        login_id=form.cleaned_data.get("login_id", ""),
        passcode=form.cleaned_data.get("passcode", ""),
        path=request.path,
    )
    if result.authenticated and result.user is not None:
        login_user(request, result.user)
        return redirect("requester:dashboard")

    status_code = 429 if result.error_code == "cooldown_active" else 401
    response = render(
        request,
        "requester/login.html",
        {
            "interface_id": "IF-002",
            "form": form,
            "error_message": result.message,
        },
        status=status_code,
    )
    if result.cooldown_remaining_seconds > 0:
        response["Retry-After"] = str(result.cooldown_remaining_seconds)
    add_never_cache_headers(response)
    return response


@require_http_methods(["GET", "POST"])
def requester_register_view(request: HttpRequest) -> HttpResponse:
    """IF-002 / UC-08 / FR-011 / FR-012: Public registration screen for authorized faculty."""
    existing_user: UserAccount | None = getattr(request, "user_account", None)
    if existing_user is not None:
        if existing_user.role == UserAccount.Role.REQUESTER:
            return redirect("requester:dashboard")
        record_denied_access(
            user=existing_user,
            path=request.path,
            method=request.method or "GET",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    if request.method == "GET":
        return _render_register_page(request, form=RequesterRegistrationForm(), status=200)

    form = RequesterRegistrationForm(request.POST)
    if not form.is_valid():
        status_code = _REGISTRATION_ERROR_STATUS_MAP.get(form.error_code, 400)
        return _render_register_page(
            request,
            form=form,
            error_message=_first_form_error_message(form),
            status=status_code,
        )

    try:
        account = register_requester(
            login_id=form.cleaned_data["login_id"],
            full_name=form.cleaned_data["full_name"],
            passcode=form.cleaned_data["passcode"],
            affiliation=form.cleaned_data["affiliation"],
            office=form.cleaned_data["office"],
            privacy_consent=bool(form.cleaned_data.get("privacy_consent", False)),
        )
    except RequesterRegistrationError as exc:
        status_code = _REGISTRATION_ERROR_STATUS_MAP.get(exc.error_code, 400)
        return _render_register_page(
            request,
            form=form,
            error_message=exc.message,
            status=status_code,
        )

    messages.success(
        request,
        f"Registration submitted for '{account.full_name}' ({account.login_id}). "
        "Your account is PENDING VPA approval.",
    )
    return redirect("requester:register")
