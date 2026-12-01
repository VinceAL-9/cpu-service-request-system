"""HTTP views for the Unit Secretary/Supervisor user-class application (IF-002)."""

from django.http import HttpRequest, HttpResponse
from django.views.decorators.http import require_GET

from core.auth import role_required
from core.models import UserAccount
from core.responses import render_role_screen


@require_GET
@role_required(UserAccount.Role.UNIT_STAFF)
def unit_dashboard_view(request: HttpRequest) -> HttpResponse:
    """IF-002: Unit Secretary or Supervisor role landing screen."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    return render_role_screen(user, interface_id="IF-002")
