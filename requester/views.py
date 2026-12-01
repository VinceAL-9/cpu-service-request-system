"""HTTP views for the Requester user-class application (IF-003)."""

from django.http import HttpRequest, HttpResponse
from django.views.decorators.http import require_GET

from core.auth import role_required
from core.models import UserAccount
from core.responses import render_role_screen


@require_GET
@role_required(UserAccount.Role.REQUESTER)
def requester_dashboard_view(request: HttpRequest) -> HttpResponse:
    """IF-003: Requester role landing screen."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    return render_role_screen(user, interface_id="IF-003")
