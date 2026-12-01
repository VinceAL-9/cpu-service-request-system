"""Shared authentication and entry-point views for all user classes."""

from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from core.auth import (
    authenticate_user,
    get_role_home_url,
    login_user,
    logout_user,
)
from core.forms import LoginForm
from core.models import UserAccount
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
        return plain_text_response("Login", status=200, never_cache=True)

    form = LoginForm(request.POST)
    if not form.is_valid():
        return plain_text_response("Invalid login request.", status=400, never_cache=False)

    user = authenticate_user(
        login_id=form.cleaned_data["login_id"],
        passcode=form.cleaned_data["passcode"],
    )
    if user is None:
        return plain_text_response("Invalid credentials.", status=401, never_cache=False)

    login_user(request, user)
    return redirect(get_role_home_url(user.role))


@require_POST
def logout_view(request: HttpRequest) -> HttpResponse:
    """Invalidate the current session and redirect to login."""
    logout_user(request)
    return redirect("core:login")
