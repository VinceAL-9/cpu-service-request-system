"""Shared HTTP response builders used across user-class applications."""

from django.http import HttpRequest, HttpResponse
from django.urls import reverse
from django.utils.cache import add_never_cache_headers

from core.auth import get_screens_for_role
from core.models import UserAccount


def is_htmx(request: HttpRequest) -> bool:
    """Return True when the request was initiated by HTMX."""
    return bool(getattr(request, "htmx", False)) or request.headers.get("HX-Request") == "true"


def plain_text_response(
    body: str,
    *,
    status: int = 200,
    never_cache: bool = True,
) -> HttpResponse:
    """Build a UTF-8 plain-text HTTP response with optional no-store cache headers."""
    response = HttpResponse(
        body,
        status=status,
        content_type="text/plain; charset=utf-8",
    )
    if never_cache:
        add_never_cache_headers(response)
    return response


def render_role_screen(user: UserAccount, interface_id: str) -> HttpResponse:
    """Return a backend-only response listing solely the screens designated for the user's role."""
    screens = get_screens_for_role(user.role)
    lines = [
        f"Interface: {interface_id}",
        f"Role: {user.role}",
        "Allowed Screens:",
    ]
    for screen in screens:
        lines.append(f"- {screen.interface_id}: {screen.name} ({reverse(screen.url_name)})")

    return plain_text_response("\n".join(lines), status=200, never_cache=True)
