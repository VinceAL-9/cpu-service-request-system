"""Shared authentication, dynamic passcode policy, cooldown, and 4-role RBAC (DR-090..DR-091, NFR-014, NFR-017, NFR-018)."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import wraps
import hashlib
import logging
import math
import re

from django.conf import settings
from django.contrib.auth.hashers import check_password, make_password
from django.core.cache import cache
from django.db import DatabaseError
from django.http import HttpRequest, HttpResponse, HttpResponseBase
from django.shortcuts import redirect
from django.urls import reverse
from django.utils import timezone

from core.audit import AuditWriteError, record_audit_entry
from core.models import AuditLogEntry, ServiceRequest, UserAccount

logger = logging.getLogger(__name__)

SESSION_USER_ID_KEY = "user_account_id"
ACCESS_DENIED_MESSAGE = "Access denied."
_DUMMY_PASSCODE_HASH = make_password("dummy-passcode-for-timing-parity")

LOGIN_COOLDOWN_SECONDS: int = int(getattr(settings, "LOGIN_COOLDOWN_SECONDS", 5))
LOGIN_COOLDOWN_CACHE_TTL: int = int(getattr(settings, "LOGIN_COOLDOWN_CACHE_TTL", 60))
PASSCODE_MIN_LENGTH: int = int(getattr(settings, "PASSCODE_MIN_LENGTH", 8))
PASSCODE_MAX_LENGTH: int = int(getattr(settings, "PASSCODE_MAX_LENGTH", 128))
_LOGIN_COOLDOWN_CACHE_PREFIX = "account_login_cooldown"

_HAS_LETTER_RE = re.compile(r"[A-Za-z]")
_HAS_DIGIT_RE = re.compile(r"\d")
_HAS_SYMBOL_RE = re.compile(r"[^A-Za-z0-9\s]")

UNIT_STAFF_INVALID_CREDENTIALS_MESSAGE = (
    "Invalid employee ID or passcode. Please wait {seconds} seconds before trying again."
)


@dataclass(frozen=True, slots=True)
class RoleScreen:
    """Metadata describing a screen designated for a specific role."""

    interface_id: str
    name: str
    url_name: str


@dataclass(frozen=True, slots=True)
class AuthResult:
    """Outcome of a role-portal login attempt using unified passcode and cooldown rules."""

    authenticated: bool
    user: UserAccount | None
    cooldown_remaining_seconds: int
    error_code: str
    message: str


# Backwards-compatible alias for unit auth callers.
UnitStaffAuthResult = AuthResult


DEFAULT_ROLE_INTERFACES: dict[str, tuple[dict[str, str], ...]] = {
    UserAccount.Role.VPA: (
        {
            "interface_id": "IF-011",
            "name": "VPA Administrative Oversight",
            "url_name": "vpa:dashboard",
        },
    ),
    UserAccount.Role.UNIT_DIRECTOR: (
        {
            "interface_id": "IF-011",
            "name": "Unit Director Triage and Oversight",
            "url_name": "director:dashboard",
        },
    ),
    UserAccount.Role.UNIT_STAFF: (
        {
            "interface_id": "IF-013",
            "name": "Unit Operations Interface",
            "url_name": "unit:dashboard",
        },
    ),
    UserAccount.Role.REQUESTER: (
        {
            "interface_id": "IF-012",
            "name": "Requester Portal",
            "url_name": "requester:dashboard",
        },
    ),
}


def validate_passcode_complexity(raw_passcode: str) -> list[str]:
    """Return a list of unmet NFR-014 dynamic passcode policy rules (empty when valid)."""
    errors: list[str] = []
    min_len = int(getattr(settings, "PASSCODE_MIN_LENGTH", PASSCODE_MIN_LENGTH))
    max_len = int(getattr(settings, "PASSCODE_MAX_LENGTH", PASSCODE_MAX_LENGTH))
    if not isinstance(raw_passcode, str) or len(raw_passcode) < min_len:
        errors.append(f"Must be at least {min_len} characters long.")
    if isinstance(raw_passcode, str) and len(raw_passcode) > max_len:
        errors.append(f"Must be at most {max_len} characters long.")
    if not isinstance(raw_passcode, str) or not _HAS_LETTER_RE.search(raw_passcode):
        errors.append("Must contain at least one letter.")
    if not isinstance(raw_passcode, str) or not _HAS_DIGIT_RE.search(raw_passcode):
        errors.append("Must contain at least one digit.")
    if not isinstance(raw_passcode, str) or not _HAS_SYMBOL_RE.search(raw_passcode):
        errors.append("Must contain at least one symbol.")
    return errors


def hash_passcode(raw_passcode: str) -> str:
    """Return a salted cryptographic hash for a user passcode (NFR-014, DR-104)."""
    return make_password(raw_passcode)


def verify_passcode(raw_passcode: str, passcode_hash: str) -> bool:
    """Verify a plaintext passcode against its stored cryptographic hash."""
    if not raw_passcode or not passcode_hash:
        return False
    return check_password(raw_passcode, passcode_hash)


def verify_dummy_passcode(raw_passcode: str = "invalid") -> None:
    """Perform a constant-work dummy hash check to preserve authentication timing parity."""
    check_password(raw_passcode or "invalid", _DUMMY_PASSCODE_HASH)


def _get_cooldown_seconds() -> int:
    return int(getattr(settings, "LOGIN_COOLDOWN_SECONDS", LOGIN_COOLDOWN_SECONDS))


def _get_cooldown_cache_ttl() -> int:
    return int(getattr(settings, "LOGIN_COOLDOWN_CACHE_TTL", LOGIN_COOLDOWN_CACHE_TTL))


def _login_cooldown_cache_key(account_key: str) -> str:
    return f"{_LOGIN_COOLDOWN_CACHE_PREFIX}:{account_key}"


def login_account_key(login_id: str, user: UserAccount | None = None) -> str:
    """Derive a stable per-account cooldown key scoped across all login portals (NFR-017)."""
    if user is not None:
        return f"user:{user.user_id}"
    normalized = (login_id or "").strip().casefold()
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    return f"missing:{digest}"


def check_login_cooldown(account_key: str) -> int:
    """Return whole seconds remaining in an active per-account cooldown, or 0 (NFR-017)."""
    cache_key = _login_cooldown_cache_key(account_key)
    cooldown_until: datetime | None = cache.get(cache_key)
    if cooldown_until is None:
        return 0

    remaining_seconds = (cooldown_until - timezone.now()).total_seconds()
    if remaining_seconds <= 0:
        cache.delete(cache_key)
        return 0
    return max(1, math.ceil(remaining_seconds))


def record_failed_login_cooldown(account_key: str) -> int:
    """Start the exact 5-second login cooldown for an account key (NFR-017)."""
    cooldown_seconds = _get_cooldown_seconds()
    cache.set(
        _login_cooldown_cache_key(account_key),
        timezone.now() + timedelta(seconds=cooldown_seconds),
        timeout=_get_cooldown_cache_ttl(),
    )
    return cooldown_seconds


def clear_login_cooldown(account_key: str) -> None:
    """Clear any stored cooldown state for an account key."""
    cache.delete(_login_cooldown_cache_key(account_key))


# Convenience aliases for existing call sites.
get_unit_staff_cooldown_remaining = check_login_cooldown
trigger_unit_staff_cooldown = record_failed_login_cooldown
clear_unit_staff_cooldown = clear_login_cooldown


def _failed_auth_result(
    *,
    user: UserAccount | None,
    account_key: str,
    path: str,
    error_code: str,
    label: str = "Login",
) -> AuthResult:
    cooldown_seconds = record_failed_login_cooldown(account_key)
    if user is not None:
        record_denied_access(
            user=user,
            path=path,
            method="POST",
            reason=f"{label} failed: {error_code}.",
        )
    return AuthResult(
        authenticated=False,
        user=None,
        cooldown_remaining_seconds=cooldown_seconds,
        error_code=error_code,
        message=UNIT_STAFF_INVALID_CREDENTIALS_MESSAGE.format(seconds=cooldown_seconds),
    )


def authenticate_account_with_cooldown(
    *,
    login_id: str,
    passcode: str,
    allowed_roles: frozenset[str] | None = None,
    require_unit: bool = False,
    path: str = "/login/",
    label: str = "Login",
) -> AuthResult:
    """Authenticate an account with dynamic passcode verification and exact 5s per-account cooldown."""
    normalized_login_id = login_id.strip() if isinstance(login_id, str) else ""
    qs = UserAccount.objects.select_related("unit", "office")
    if normalized_login_id:
        user = qs.filter(login_id=normalized_login_id).first()
    else:
        user = None

    # Scope cooldown by account ID when known, otherwise by login_id digest.
    account_key = login_account_key(normalized_login_id, user)

    remaining = check_login_cooldown(account_key)
    if remaining > 0:
        logger.warning(
            "Login blocked by active cooldown",
            extra={"cooldown_remaining_seconds": remaining, "path": path},
        )
        return AuthResult(
            authenticated=False,
            user=None,
            cooldown_remaining_seconds=remaining,
            error_code="cooldown_active",
            message=f"Too many attempts. Please wait {remaining} second(s) before trying again.",
        )

    if not normalized_login_id or not isinstance(passcode, str) or not passcode:
        verify_dummy_passcode("invalid")
        return _failed_auth_result(
            user=user,
            account_key=account_key,
            path=path,
            error_code="invalid_credentials",
            label=label,
        )

    if user is None:
        verify_dummy_passcode(passcode)
        return _failed_auth_result(
            user=None,
            account_key=account_key,
            path=path,
            error_code="invalid_credentials",
            label=label,
        )

    if not verify_passcode(passcode, user.passcode_hash):
        return _failed_auth_result(
            user=user,
            account_key=account_key,
            path=path,
            error_code="invalid_credentials",
            label=label,
        )

    if allowed_roles is not None and user.role not in allowed_roles:
        return _failed_auth_result(
            user=user,
            account_key=account_key,
            path=path,
            error_code="role_mismatch",
            label=label,
        )

    if (require_unit or user.role == UserAccount.Role.UNIT_STAFF) and user.unit_id is None:
        return _failed_auth_result(
            user=user,
            account_key=account_key,
            path=path,
            error_code="no_unit_assigned",
            label=label,
        )

    if not user.is_active or user.account_status != UserAccount.AccountStatus.ACTIVE:
        return _failed_auth_result(
            user=user,
            account_key=account_key,
            path=path,
            error_code="account_inactive",
            label=label,
        )

    clear_login_cooldown(account_key)
    return AuthResult(
        authenticated=True,
        user=user,
        cooldown_remaining_seconds=0,
        error_code="",
        message="",
    )


def authenticate_unit_staff(
    *,
    login_id: str,
    passcode: str,
    path: str = "/unit/login/",
) -> AuthResult:
    """Authenticate active, unit-linked Unit Secretary or Supervisor with dynamic passcode and 5s cooldown (FR-061)."""
    return authenticate_account_with_cooldown(
        login_id=login_id,
        passcode=passcode,
        allowed_roles=frozenset({UserAccount.Role.UNIT_STAFF}),
        require_unit=True,
        path=path,
        label="Unit staff login",
    )


def authenticate_user(login_id: str, passcode: str) -> UserAccount | None:
    """Authenticate an active, approved UserAccount by Employee ID and passcode (dynamic policy)."""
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

    if not verify_passcode(passcode, user.passcode_hash):
        return None

    if not user.is_active or user.account_status != UserAccount.AccountStatus.ACTIVE:
        return None

    return user


def change_user_passcode(
    *,
    request: HttpRequest,
    user: UserAccount,
    current_passcode: str,
    new_passcode: str,
    confirm_passcode: str,
) -> tuple[bool, list[str]]:
    """Update an authenticated user's passcode with NFR-014 checks, session rotation, and audit logging (FR-082)."""
    errors: list[str] = []
    if not verify_passcode(current_passcode, user.passcode_hash):
        errors.append("Current passcode is incorrect.")

    errors.extend(validate_passcode_complexity(new_passcode))
    if new_passcode != confirm_passcode:
        errors.append("New passcode and confirmation do not match.")
    if errors:
        return False, errors

    new_hash = hash_passcode(new_passcode)
    try:
        from django.db import transaction

        with transaction.atomic():
            user.passcode_hash = new_hash
            user.save(update_fields=["passcode_hash"])
            record_audit_entry(
                actor=user,
                action=AuditLogEntry.Action.STATUS_CHANGE,
                old_value="Passcode updated",
                new_value=f"Passcode rotated for {user.login_id}",
                reason="Self-service passcode update (FR-082)",
                service_request=None,
            )
    except (AuditWriteError, DatabaseError):
        logger.exception("Passcode update failed", extra={"user_id": user.user_id})
        user.refresh_from_db(fields=["passcode_hash"])
        return False, ["Passcode could not be updated. Try again."]

    request.session.cycle_key()
    request.session[SESSION_USER_ID_KEY] = user.user_id
    return True, []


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
    """Persist an immutable DENIED_DELETION audit entry whenever any user attempts to delete a ServiceRequest (FR-041, BR-29)."""
    resolved_reason = reason or (
        f"Blocked {method} deletion attempt on {service_request.request_number} by {user.role}"
        if service_request is not None
        else f"Blocked {method} deletion attempt on {path} by {user.role}"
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
    """Enforce server-side role isolation on a view (default-deny, NFR-018)."""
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
