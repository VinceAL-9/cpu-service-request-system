"""HTTP views for the Unit Director administrative interface (IF-011)."""

from django.http import HttpRequest, HttpResponse
from django.shortcuts import render
from django.utils.cache import add_never_cache_headers
from django.views.decorators.http import require_GET

from core.auth import role_required
from core.models import UserAccount


@require_GET
@role_required(UserAccount.Role.UNIT_DIRECTOR, UserAccount.Role.VPA)
def director_dashboard_view(request: HttpRequest) -> HttpResponse:
    """Placeholder dashboard for Unit Director (IF-011); expanded in Sprints 1–6."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    response = render(
        request,
        "director/dashboard.html",
        {"user_account": user},
        status=200,
    )
    add_never_cache_headers(response)
    return response
