"""HTTP views for the VPA user-class application (IF-001)."""

from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect
from django.views.decorators.http import require_GET, require_http_methods

from core.auth import (
    ACCESS_DENIED_MESSAGE,
    login_user,
    record_denied_access,
    role_required,
)
from core.models import UserAccount
from core.responses import plain_text_response, render_role_screen
from vpa.forms import VPALoginForm
from vpa.services import authenticate_vpa_passcode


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
        return plain_text_response("VPA Login", status=200, never_cache=True)

    form = VPALoginForm(request.POST)
    if not form.is_valid():
        return plain_text_response("Invalid login request.", status=400, never_cache=False)

    result = authenticate_vpa_passcode(
        passcode=form.cleaned_data.get("passcode", ""),
        login_id=form.cleaned_data.get("login_id") or None,
        path=request.path,
    )
    if result.authenticated and result.user is not None:
        login_user(request, result.user)
        return redirect("vpa:dashboard")

    status_code = 429 if result.error_code == "cooldown_active" else 401
    response = plain_text_response(result.message, status=status_code, never_cache=True)
    if result.cooldown_remaining_seconds > 0:
        response["Retry-After"] = str(result.cooldown_remaining_seconds)
    return response


@require_GET
@role_required(UserAccount.Role.VPA)
def vpa_dashboard_view(request: HttpRequest) -> HttpResponse:
    """IF-001: VPA role landing screen."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    return render_role_screen(user, interface_id="IF-001")
