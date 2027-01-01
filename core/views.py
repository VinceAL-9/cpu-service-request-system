"""Shared authentication, health-check, and entry-point views for all user classes."""

from collections.abc import Iterable
from datetime import datetime, time
import logging
from zoneinfo import ZoneInfo

from django.conf import settings
from django.contrib import messages
from django.db import DatabaseError, connection
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.utils.cache import add_never_cache_headers
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from core.auth import (
    authenticate_account_with_cooldown,
    change_user_passcode,
    get_role_home_url,
    login_user,
    logout_user,
    record_denied_deletion,
)
from core.forms import LoginForm, PasscodeChangeForm
from core.models import (
    SERVICE_REQUEST_DELETION_FORBIDDEN_MESSAGE,
    ServiceRequest,
    UserAccount,
)
from core.responses import plain_text_response

logger = logging.getLogger(__name__)

MANILA_TZ = ZoneInfo("Asia/Manila")
OPERATIONAL_HOURS_START = time(7, 30)
OPERATIONAL_HOURS_END = time(17, 0)
WEEKDAY_AVAILABILITY_MINIMUM_PCT = 99.0


def is_within_weekday_operational_window(dt: datetime) -> bool:
    """Return True iff dt falls within Monday–Friday 07:30–17:00 Asia/Manila (NFR-013, CON-12)."""
    aware = timezone.make_aware(dt, MANILA_TZ) if timezone.is_naive(dt) else dt
    local_dt = aware.astimezone(MANILA_TZ)
    if local_dt.weekday() >= 5:
        return False
    current_time = local_dt.time()
    return OPERATIONAL_HOURS_START <= current_time <= OPERATIONAL_HOURS_END


def compute_weekday_operational_uptime_pct(
    probes: Iterable[tuple[datetime, bool]],
) -> float:
    """Compute percentage uptime strictly across weekday 07:30–17:00 UTC+08:00 probes (NFR-013, CON-12)."""
    total = 0
    healthy = 0
    for ts, is_up in probes:
        if not is_within_weekday_operational_window(ts):
            continue
        total += 1
        if is_up:
            healthy += 1
    if total == 0:
        return 100.0
    return round((healthy / total) * 100.0, 2)


@require_GET
def healthz_view(request: HttpRequest) -> HttpResponse:
    """NFR-013: Lightweight liveness/readiness probe returning 200 on healthy DB and 503 on DB outage."""
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            row = cursor.fetchone()
        if not row or row[0] != 1:
            raise DatabaseError("Unexpected database readiness probe result.")
    except DatabaseError:
        logger.exception("Database readiness check failed on /healthz/")
        response = JsonResponse({"status": "unavailable"}, status=503)
        add_never_cache_headers(response)
        return response

    response = JsonResponse({"status": "ok"}, status=200)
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
    """Authenticate a UserAccount with dynamic passcode + 5s cooldown and redirect to its role screen."""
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
        response = render(
            request,
            "core/login.html",
            {"form": form, "error_message": "Invalid login request."},
            status=400,
        )
        add_never_cache_headers(response)
        return response

    result = authenticate_account_with_cooldown(
        login_id=form.cleaned_data["login_id"],
        passcode=form.cleaned_data["passcode"],
        path=request.path,
        label="Shared login",
    )
    if result.authenticated and result.user is not None:
        login_user(request, result.user)
        if result.user.role == UserAccount.Role.UNIT_STAFF:
            messages.success(request, "Signed in successfully.")
        return redirect(get_role_home_url(result.user.role))

    status_code = 429 if result.error_code == "cooldown_active" else 401
    response = render(
        request,
        "core/login.html",
        {"form": form, "error_message": result.message},
        status=status_code,
    )
    if result.cooldown_remaining_seconds > 0:
        response["Retry-After"] = str(result.cooldown_remaining_seconds)
    add_never_cache_headers(response)
    return response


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


@require_http_methods(["GET", "POST"])
def passcode_change_view(request: HttpRequest) -> HttpResponse:
    """FR-082 / NFR-014: Self-service passcode update across all four authenticated roles."""
    user: UserAccount | None = getattr(request, "user_account", None)
    if user is None:
        return redirect(settings.LOGIN_URL)

    if request.method == "GET":
        response = render(
            request,
            "core/passcode_change.html",
            {"user_account": user, "form": PasscodeChangeForm(), "errors": []},
            status=200,
        )
        add_never_cache_headers(response)
        return response

    form = PasscodeChangeForm(request.POST)
    form.is_valid()
    ok, errors = change_user_passcode(
        request=request,
        user=user,
        current_passcode=form.cleaned_data.get("current_passcode", ""),
        new_passcode=form.cleaned_data.get("new_passcode", ""),
        confirm_passcode=form.cleaned_data.get("confirm_passcode", ""),
    )
    if ok:
        messages.success(request, "Passcode updated successfully.")
        return redirect("core:passcode_change")

    status_code = 500 if "Passcode could not be updated. Try again." in errors else 400
    response = render(
        request,
        "core/passcode_change.html",
        {"user_account": user, "form": form, "errors": errors},
        status=status_code,
    )
    add_never_cache_headers(response)
    return response
