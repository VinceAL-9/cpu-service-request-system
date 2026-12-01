"""Session middleware attaching the authenticated UserAccount to each request."""

from collections.abc import Callable

from django.http import HttpRequest, HttpResponse

from core.auth import get_user_from_session


class UserAccountSessionMiddleware:
    """Attach `request.user_account` from the active Django session."""

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        request.user_account = get_user_from_session(request)  # type: ignore[attr-defined]
        return self.get_response(request)
