"""Shared authentication, session management, and role-based route guards (DR-011, DR-012, NFR-005)."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import wraps
import hashlib
import logging
import math

from django.conf import settings
from django.contrib.auth.hashers import check_password, make_password
from django.core.cache import cache
from django.http import HttpRequest, HttpResponse, HttpResponseBase
from django.shortcuts import redirect
from django.urls import reverse
from django.utils import timezone

from core.models import AuditLogEntry, ServiceRequest, UserAccount

logger = logging.getLogger(__name__)

SESSION_USER_ID_KEY = "user_account_id"
ACCESS_DENIED_MESSAGE = "Access denied."
_DUMMY_PASSCODE_HASH = make_password("dummy-passcode-for-timing-parity")

UNIT_STAFF_PASSCODE_LENGTH: int = getattr(settings, "UNIT_STAFF_PASSCODE_LENGTH", 15)
UNIT_STAFF_COOLDOWN_SECONDS: int = getattr(settings, "UNIT_STAFF_COOLDOWN_SECONDS", 5)
UNIT_STAFF_COOLDOWN_CACHE_TTL: int = getattr(settings, "UNIT_STAFF_COOLDOWN_CACHE_TTL", 60)
UNIT_STAFF_INVALID_CREDENTIALS_MESSAGE = (
    "Invalid supervisor ID or passcode. Please wait {seconds} seconds before trying again."
)
_UNIT_STAFF_COOLDOWN_CACHE_PREFIX = "unit_staff_login_cooldown"


def _passcode_length_for_role(role: str) -> int | None:
    """Return the configured exact passcode length for a UserAccount role."""
    role_lengths = {
        UserAccount.Role.VPA: getattr(settings, "VPA_PASSCODE_LENGTH", 20),
        UserAccount.Role.UNIT_STAFF: getattr(settings, "UNIT_STAFF_PASSCODE_LENGTH", 15),
        UserAccount.Role.REQUESTER: getattr(settings, "REQUESTER_PASSCODE_LENGTH", 15),
    }
    configured_length = role_lengths.get(role)
    return int(configured_length) if configured_length is not None else None


@dataclass(frozen=True, slots=True)
class RoleScreen:
    """Metadata describing a screen designated for a specific role."""

    interface_id: str
    name: str
    url_name: str


@dataclass(frozen=True, slots=True)
class UnitStaffAuthResult:
    """Outcome of a Unit Secretary or Supervisor login attempt."""

    authenticated: bool
    user: UserAccount | None
    cooldown_remaining_seconds: int
    error_code: str
    message: str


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


def _get_unit_staff_passcode_length() -> int:
    return int(getattr(settings, "UNIT_STAFF_PASSCODE_LENGTH", UNIT_STAFF_PASSCODE_LENGTH))


def _get_unit_staff_cooldown_seconds() -> int:
    return int(getattr(settings, "UNIT_STAFF_COOLDOWN_SECONDS", UNIT_STAFF_COOLDOWN_SECONDS))


def _get_unit_staff_cooldown_cache_ttl() -> int:
    return int(
        getattr(settings, "UNIT_STAFF_COOLDOWN_CACHE_TTL", UNIT_STAFF_COOLDOWN_CACHE_TTL)
    )


def _unit_staff_cooldown_cache_key(account_key: str) -> str:
    return f"{_UNIT_STAFF_COOLDOWN_CACHE_PREFIX}:{account_key}"


def get_unit_staff_cooldown_remaining(account_key: str) -> int:
    """Return whole seconds remaining in an active Unit staff login cooldown, or 0."""
    cache_key = _unit_staff_cooldown_cache_key(account_key)
    cooldown_until: datetime | None = cache.get(cache_key)
    if cooldown_until is None:
        return 0

    remaining_seconds = (cooldown_until - timezone.now()).total_seconds()
    if remaining_seconds <= 0:
        cache.delete(cache_key)
        return 0
    return max(1, math.ceil(remaining_seconds))


def trigger_unit_staff_cooldown(account_key: str) -> int:
    """Start the configured login cooldown for a Unit staff account key."""
    cooldown_seconds = _get_unit_staff_cooldown_seconds()
    cache.set(
        _unit_staff_cooldown_cache_key(account_key),
        timezone.now() + timedelta(seconds=cooldown_seconds),
        timeout=_get_unit_staff_cooldown_cache_ttl(),
    )
    return cooldown_seconds


def clear_unit_staff_cooldown(account_key: str) -> None:
    """Clear any stored Unit staff cooldown state."""
    cache.delete(_unit_staff_cooldown_cache_key(account_key))


def _unit_staff_account_key(login_id: str, user: UserAccount | None) -> str:
    if user is not None:
        return str(user.user_id)
    digest = hashlib.sha256(login_id.casefold().encode("utf-8")).hexdigest()
    return f"missing:{digest}"


def _failed_unit_staff_authentication(
    *,
    user: UserAccount | None,
    account_key: str,
    path: str,
    error_code: str,
) -> UnitStaffAuthResult:
    cooldown_seconds = trigger_unit_staff_cooldown(account_key)
    if user is not None:
        record_denied_access(
            user=user,
            path=path,
            method="POST",
            reason=f"Unit staff login failed: {error_code}.",
        )
    return UnitStaffAuthResult(
        authenticated=False,
        user=None,
        cooldown_remaining_seconds=cooldown_seconds,
        error_code=error_code,
        message=UNIT_STAFF_INVALID_CREDENTIALS_MESSAGE.format(seconds=cooldown_seconds),
    )


def authenticate_unit_staff(
    *,
    login_id: str,
    passcode: str,
    path: str = "/unit/login/",
) -> UnitStaffAuthResult:
    """Authenticate active, unit-linked Unit staff with a 15-character passcode and cooldown."""
    passcode_length = _get_unit_staff_passcode_length()
    normalized_login_id = login_id.strip() if isinstance(login_id, str) else ""
    user = (
        UserAccount.objects.select_related("unit", "office")
        .filter(
            login_id=normalized_login_id,
            role=UserAccount.Role.UNIT_STAFF,
            unit__isnull=False,
        )
        .first()
        if normalized_login_id
        else None
    )
    account_key = _unit_staff_account_key(normalized_login_id, user)

    remaining = get_unit_staff_cooldown_remaining(account_key)
    if remaining > 0:
        logger.warning(
            "Unit staff login blocked by active cooldown",
            extra={
                "cooldown_remaining_seconds": remaining,
                "path": path,
            },
        )
        return UnitStaffAuthResult(
            authenticated=False,
            user=None,
            cooldown_remaining_seconds=remaining,
            error_code="cooldown_active",
            message=f"Too many attempts. Please wait {remaining} second(s) before trying again.",
        )

    if not normalized_login_id or not isinstance(passcode, str) or len(passcode) != passcode_length:
        verify_dummy_passcode(passcode if isinstance(passcode, str) and passcode else "invalid")
        return _failed_unit_staff_authentication(
            user=user,
            account_key=account_key,
            path=path,
            error_code="invalid_length",
        )

    if user is None:
        verify_dummy_passcode(passcode)
        return _failed_unit_staff_authentication(
            user=None,
            account_key=account_key,
            path=path,
            error_code="invalid_credentials",
        )

    if not verify_passcode(passcode, user.passcode_hash):
        return _failed_unit_staff_authentication(
            user=user,
            account_key=account_key,
            path=path,
            error_code="invalid_credentials",
        )

    if not user.is_active or user.account_status != UserAccount.AccountStatus.ACTIVE:
        return _failed_unit_staff_authentication(
            user=user,
            account_key=account_key,
            path=path,
            error_code="account_inactive",
        )

    clear_unit_staff_cooldown(account_key)
    return UnitStaffAuthResult(
        authenticated=True,
        user=user,
        cooldown_remaining_seconds=0,
        error_code="",
        message="",
    )


def authenticate_user(login_id: str, passcode: str) -> UserAccount | None:
    """Authenticate an active, approved UserAccount by login_id and passcode."""
    normalized_login_id = login_id.strip() if isinstance(login_id, str) else ""
    if not normalized_login_id or not isinstance(passcode, str) or not passcode:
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

    expected_length = _passcode_length_for_role(user.role)
    if expected_length is None or len(passcode) != expected_length:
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


def record_denied_deletion(
    *,
    user: UserAccount,
    service_request: ServiceRequest | None,
    path: str = "",
    method: str = "DELETE",
    reason: str | None = None,
) -> AuditLogEntry:
    """Persist an immutable DENIED_DELETION audit entry whenever any user attempts to delete a ServiceRequest (FR-041, BR-017, DR-051)."""
    resolved_reason = (
        reason
        or (
            f"Blocked {method} deletion attempt on {service_request.request_number} by {user.role}"
            if service_request is not None
            else f"Blocked {method} deletion attempt on {path} by {user.role}"
        )
    )
    old_val = (
        f"{service_request.request_number} ({service_request.status})"
        if service_request is not None
        else user.role
    )
    entry = AuditLogEntry.objects.create(
        action=AuditLogEntry.Action.DENIED_DELETION,
        old_value=old_val[:500],
        new_value="Deletion blocked",
        reason=resolved_reason[:300],
        user=user,
        request=service_request,
    )
    logger.warning(
        "ServiceRequest deletion blocked",
        extra={
            "user_id": user.user_id,
            "role": user.role,
            "request_id": service_request.request_id if service_request is not None else None,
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
