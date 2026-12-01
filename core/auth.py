"""Shared authentication, session management, and role-based route guards (DR-011, DR-012, NFR-005)."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from functools import wraps
import logging

from django.conf import settings
from django.contrib.auth.hashers import check_password, make_password
from django.http import HttpRequest, HttpResponse, HttpResponseBase
from django.shortcuts import redirect
from django.urls import reverse

from core.models import AuditLogEntry, UserAccount

logger = logging.getLogger(__name__)

SESSION_USER_ID_KEY = "user_account_id"
ACCESS_DENIED_MESSAGE = "Access denied."
_DUMMY_PASSCODE_HASH = make_password("dummy-passcode-for-timing-parity")


@dataclass(frozen=True, slots=True)
class RoleScreen:
    """Metadata describing a screen designated for a specific role."""

    interface_id: str
    name: str
    url_name: str


DEFAULT_ROLE_INTERFACES: dict[str, tuple[dict[str, str], ...]] = {
    UserAccount.Role.VPA: (
        {
            "interface_id": "IF-001",
            "name": "VPA Oversight Dashboard",
            "url_name": "vpa:dashboard",
        },
    ),
    UserAccount.Role.UNIT_STAFF: (
        {
            "interface_id": "IF-002",
            "name": "Unit Staff Dashboard",
            "url_name": "unit:dashboard",
        },
    ),
    UserAccount.Role.REQUESTER: (
        {
            "interface_id": "IF-003",
            "name": "Requester Portal",
            "url_name": "requester:dashboard",
        },
    ),
}


def hash_passcode(raw_passcode: str) -> str:
    """Return a salted cryptographic hash for a user passcode (NFR-005, DR-081)."""
    return make_password(raw_passcode)


def verify_passcode(raw_passcode: str, passcode_hash: str) -> bool:
    """Verify a plaintext passcode against its stored cryptographic hash."""
    if not raw_passcode or not passcode_hash:
        return False
    return check_password(raw_passcode, passcode_hash)


def verify_dummy_passcode(raw_passcode: str = "invalid") -> None:
    """Perform a constant-work dummy hash check to preserve authentication timing parity."""
    check_password(raw_passcode or "invalid", _DUMMY_PASSCODE_HASH)


def authenticate_user(login_id: str, passcode: str) -> UserAccount | None:
    """Authenticate an active, approved UserAccount by login_id and passcode."""
    normalized_login_id = login_id.strip()
    if not normalized_login_id or not passcode:
        verify_dummy_passcode("invalid")
        return None

    user = (
        UserAccount.objects.select_related("unit", "office")
        .filter(login_id=normalized_login_id)
        .first()
    )
    if user is None:
        verify_dummy_passcode(passcode)
        return None

    passcode_valid = verify_passcode(passcode, user.passcode_hash)
    if not passcode_valid:
        return None

    if not user.is_active or user.account_status != UserAccount.AccountStatus.ACTIVE:
        return None

    return user


def login_user(request: HttpRequest, user: UserAccount) -> None:
    """Establish an authenticated session for user with session key rotation."""
    request.session.cycle_key()
    request.session[SESSION_USER_ID_KEY] = user.user_id
    request.user_account = user  # type: ignore[attr-defined]


def logout_user(request: HttpRequest) -> None:
    """Terminate the current UserAccount session."""
    request.session.flush()
    request.user_account = None  # type: ignore[attr-defined]


def get_user_from_session(request: HttpRequest) -> UserAccount | None:
    """Resolve the active UserAccount from the current session, or None."""
    user_id = request.session.get(SESSION_USER_ID_KEY)
    if user_id is None:
        return None

    user = (
        UserAccount.objects.select_related("unit", "office")
        .filter(
            user_id=user_id,
            is_active=True,
            account_status=UserAccount.AccountStatus.ACTIVE,
        )
        .first()
    )
    if user is None:
        request.session.flush()
        return None
    return user


def get_screens_for_role(role: str) -> tuple[RoleScreen, ...]:
    """Return the immutable tuple of screens configured in settings for the given role."""
    configured: Mapping[str, Sequence[RoleScreen | Mapping[str, str]]] = getattr(
        settings,
        "ROLE_INTERFACES",
        DEFAULT_ROLE_INTERFACES,
    )
    raw_screens = configured.get(role)
    if raw_screens is None:
        raise ValueError(f"Unrecognized role: {role!r}")

    return tuple(
        screen
        if isinstance(screen, RoleScreen)
        else RoleScreen(
            interface_id=screen["interface_id"],
            name=screen["name"],
            url_name=screen["url_name"],
        )
        for screen in raw_screens
    )


def get_role_home_url(role: str) -> str:
    """Return the landing URL path for the given role."""
    screens = get_screens_for_role(role)
    return reverse(screens[0].url_name)


def record_denied_access(
    user: UserAccount,
    path: str,
    method: str,
    reason: str | None = None,
) -> AuditLogEntry:
    """Persist an immutable DENIED_ACCESS audit entry and emit a warning log."""
    resolved_reason = reason or f"Cross-role {method} access denied for {path}"
    entry = AuditLogEntry.objects.create(
        action=AuditLogEntry.Action.DENIED_ACCESS,
        old_value=user.role,
        new_value=path[:500],
        reason=resolved_reason[:300],
        user=user,
    )
    logger.warning(
        "Access denied",
        extra={
            "user_id": user.user_id,
            "role": user.role,
            "path": path,
            "method": method,
            "audit_log_id": entry.log_id,
        },
    )
    return entry


def role_required(
    *allowed_roles: UserAccount.Role,
) -> Callable[[Callable[..., HttpResponseBase]], Callable[..., HttpResponseBase]]:
    """Enforce server-side role isolation on a view (default-deny)."""
    if not allowed_roles:
        raise ValueError("role_required requires at least one allowed role.")

    valid_roles = set(UserAccount.Role.values)
    normalized_roles = frozenset(
        role.value if isinstance(role, UserAccount.Role) else role
        for role in allowed_roles
    )
    invalid = normalized_roles - valid_roles
    if invalid:
        raise ValueError(f"Invalid role(s) passed to role_required: {sorted(invalid)}")

    def decorator(
        view_func: Callable[..., HttpResponseBase],
    ) -> Callable[..., HttpResponseBase]:
        @wraps(view_func)
        def wrapped(
            request: HttpRequest,
            *args: object,
            **kwargs: object,
        ) -> HttpResponseBase:
            user: UserAccount | None = getattr(request, "user_account", None)
            if user is None:
                return redirect(settings.LOGIN_URL)

            if user.role not in normalized_roles:
                record_denied_access(user=user, path=request.path, method=request.method or "GET")
                return HttpResponse(
                    ACCESS_DENIED_MESSAGE,
                    status=403,
                    content_type="text/plain; charset=utf-8",
                )

            return view_func(request, *args, **kwargs)

        return wrapped

    return decorator
