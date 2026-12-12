"""Shared authentication and entry-point views for all user classes."""

from django.contrib import messages
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.utils.cache import add_never_cache_headers
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from core.auth import (
    authenticate_user,
    authenticate_unit_staff,
    get_role_home_url,
    login_user,
    logout_user,
    record_denied_deletion,
)
from core.forms import LoginForm
from core.models import (
    SERVICE_REQUEST_DELETION_FORBIDDEN_MESSAGE,
    ServiceRequest,
    UserAccount,
)
from core.responses import plain_text_response


@require_GET
def home_view(request: HttpRequest) -> HttpResponse:
    """Route authenticated users to their role home screen, or to login."""
    user: UserAccount | None = getattr(request, "user_account", None)
    if user is None:
        return redirect("core:login")
    return redirect(get_role_home_url(user.role))


@require_http_methods(["GET", "POST"])
def login_view(request: HttpRequest) -> HttpResponse:
    """Authenticate a UserAccount and redirect to its role-designated screen."""
    existing_user: UserAccount | None = getattr(request, "user_account", None)
    if existing_user is not None:
        return redirect(get_role_home_url(existing_user.role))

    if request.method == "GET":
        response = render(
            request,
            "core/login.html",
            {"form": LoginForm(), "error_message": ""},
            status=200,
        )
        add_never_cache_headers(response)
        return response

    form = LoginForm(request.POST)
    if not form.is_valid():
        return render(
            request,
            "core/login.html",
            {"form": form, "error_message": "Invalid login request."},
            status=400,
        )

    unit_staff = UserAccount.objects.filter(
        login_id=form.cleaned_data["login_id"],
        role=UserAccount.Role.UNIT_STAFF,
        unit__isnull=False,
    ).exists()
    if unit_staff:
        result = authenticate_unit_staff(
            login_id=form.cleaned_data["login_id"],
            passcode=form.cleaned_data["passcode"],
            path=request.path,
        )
        if result.authenticated and result.user is not None:
            login_user(request, result.user)
            messages.success(request, "Signed in successfully.")
            return redirect(get_role_home_url(result.user.role))

        response = render(
            request,
            "core/login.html",
            {"form": form, "error_message": "Invalid credentials."},
            status=401,
        )
        add_never_cache_headers(response)
        return response

    user = authenticate_user(
        login_id=form.cleaned_data["login_id"],
        passcode=form.cleaned_data["passcode"],
    )
    if user is None:
        return render(
            request,
            "core/login.html",
            {"form": form, "error_message": "Invalid credentials."},
            status=401,
        )

    login_user(request, user)
    return redirect(get_role_home_url(user.role))


@require_POST
def logout_view(request: HttpRequest) -> HttpResponse:
    """Invalidate the current session and redirect to login."""
    logout_user(request)
    return redirect("core:login")


@require_http_methods(["GET", "POST", "DELETE"])
def service_request_delete_blocked_view(
    request: HttpRequest,
    request_id: int,
) -> HttpResponse:
    """FR-041 / BR-017 / DR-051: Block any user regardless of role from deleting a ServiceRequest and log Denied deletion."""
    user: UserAccount | None = getattr(request, "user_account", None)
    if user is None:
        return redirect("core:login")

    service_request = ServiceRequest.objects.filter(request_id=request_id).first()
    record_denied_deletion(
        user=user,
        service_request=service_request,
        path=request.path,
        method=request.method or "DELETE",
    )
    return plain_text_response(
        SERVICE_REQUEST_DELETION_FORBIDDEN_MESSAGE,
        status=403,
        never_cache=True,
    )
