"""Backend views for authentication and role-isolated screens (IF-001, IF-002, IF-003)."""

from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect
from django.urls import reverse
from django.utils.cache import add_never_cache_headers
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from core.auth import (
    authenticate_user,
    get_role_home_url,
    get_screens_for_role,
    login_user,
    logout_user,
    role_required,
)
from core.forms import LoginForm
from core.models import UserAccount


def _render_role_screen(user: UserAccount, interface_id: str) -> HttpResponse:
    """Return a backend-only response listing solely the screens for the user's role."""
    screens = get_screens_for_role(user.role)
    lines = [
        f"Interface: {interface_id}",
        f"Role: {user.role}",
        "Allowed Screens:",
    ]
    for screen in screens:
        lines.append(f"- {screen.interface_id}: {screen.name} ({reverse(screen.url_name)})")

    response = HttpResponse(
        "\n".join(lines),
        status=200,
        content_type="text/plain; charset=utf-8",
    )
    add_never_cache_headers(response)
    return response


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
        response = HttpResponse("Login", status=200, content_type="text/plain; charset=utf-8")
        add_never_cache_headers(response)
        return response

    form = LoginForm(request.POST)
    if not form.is_valid():
        return HttpResponse(
            "Invalid login request.",
            status=400,
            content_type="text/plain; charset=utf-8",
        )

    user = authenticate_user(
        login_id=form.cleaned_data["login_id"],
        passcode=form.cleaned_data["passcode"],
    )
    if user is None:
        return HttpResponse(
            "Invalid credentials.",
            status=401,
            content_type="text/plain; charset=utf-8",
        )

    login_user(request, user)
    return redirect(get_role_home_url(user.role))


@require_POST
def logout_view(request: HttpRequest) -> HttpResponse:
    """Invalidate the current session and redirect to login."""
    logout_user(request)
    return redirect("core:login")


@require_GET
@role_required(UserAccount.Role.REQUESTER)
def requester_dashboard_view(request: HttpRequest) -> HttpResponse:
    """IF-001: Requester role landing screen."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    return _render_role_screen(user, interface_id="IF-001")


@require_GET
@role_required(UserAccount.Role.UNIT_STAFF)
def unit_dashboard_view(request: HttpRequest) -> HttpResponse:
    """IF-002: Unit Secretary or Supervisor role landing screen."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    return _render_role_screen(user, interface_id="IF-002")


@require_GET
@role_required(UserAccount.Role.VPA)
def vpa_dashboard_view(request: HttpRequest) -> HttpResponse:
    """IF-003: VPA role landing screen."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    return _render_role_screen(user, interface_id="IF-003")
