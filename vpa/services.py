"""VPA domain services: 20-character passcode login and cooldown enforcement (AS-09, DR-081)."""

from dataclasses import dataclass
from datetime import datetime, timedelta
import logging
import math

from django.conf import settings
from django.core.cache import cache
from django.utils import timezone

from core.auth import record_denied_access, verify_dummy_passcode, verify_passcode
from core.models import UserAccount

logger = logging.getLogger(__name__)

VPA_PASSCODE_LENGTH: int = getattr(settings, "VPA_PASSCODE_LENGTH", 20)
VPA_COOLDOWN_SECONDS: int = getattr(settings, "VPA_COOLDOWN_SECONDS", 5)
VPA_COOLDOWN_CACHE_TTL: int = getattr(settings, "VPA_COOLDOWN_CACHE_TTL", 60)
_VPA_COOLDOWN_CACHE_PREFIX = "vpa_login_cooldown"


@dataclass(frozen=True, slots=True)
class VPAAuthResult:
    """Outcome of a VPA 20-character passcode authentication attempt."""

    authenticated: bool
    user: UserAccount | None
    cooldown_remaining_seconds: int
    error_code: str
    message: str


def _get_passcode_length() -> int:
    return int(getattr(settings, "VPA_PASSCODE_LENGTH", VPA_PASSCODE_LENGTH))


def _get_cooldown_seconds() -> int:
    return int(getattr(settings, "VPA_COOLDOWN_SECONDS", VPA_COOLDOWN_SECONDS))


def _get_cooldown_cache_ttl() -> int:
    return int(getattr(settings, "VPA_COOLDOWN_CACHE_TTL", VPA_COOLDOWN_CACHE_TTL))


def _vpa_cooldown_cache_key(account_key: str) -> str:
    return f"{_VPA_COOLDOWN_CACHE_PREFIX}:{account_key}"


def get_vpa_cooldown_remaining(account_key: str) -> int:
    """Return whole seconds remaining in an active VPA login cooldown, or 0."""
    cache_key = _vpa_cooldown_cache_key(account_key)
    cooldown_until: datetime | None = cache.get(cache_key)
    if cooldown_until is None:
        return 0

    now = timezone.now()
    remaining_seconds = (cooldown_until - now).total_seconds()
    if remaining_seconds <= 0:
        cache.delete(cache_key)
        return 0
    return max(1, math.ceil(remaining_seconds))


def trigger_vpa_cooldown(account_key: str) -> int:
    """Start the configured login cooldown for the given VPA account key."""
    cooldown_seconds = _get_cooldown_seconds()
    cooldown_until = timezone.now() + timedelta(seconds=cooldown_seconds)
    cache.set(
        _vpa_cooldown_cache_key(account_key),
        cooldown_until,
        timeout=_get_cooldown_cache_ttl(),
    )
    return cooldown_seconds


def clear_vpa_cooldown(account_key: str) -> None:
    """Clear any stored VPA cooldown state for the given account key."""
    cache.delete(_vpa_cooldown_cache_key(account_key))


def authenticate_vpa_passcode(
    passcode: str,
    login_id: str | None = None,
    path: str = "/vpa/login/",
) -> VPAAuthResult:
    """Authenticate the VPA using a preset 20-character passcode with 5-second cooldown (AS-09, DR-081)."""
    passcode_length = _get_passcode_length()
    vpa_queryset = UserAccount.objects.select_related("unit", "office").filter(
        role=UserAccount.Role.VPA,
        is_active=True,
        account_status=UserAccount.AccountStatus.ACTIVE,
    )
    normalized_login_id = login_id.strip() if login_id else ""
    if normalized_login_id:
        vpa_queryset = vpa_queryset.filter(login_id=normalized_login_id)

    vpa_user = vpa_queryset.order_by("user_id").first()
    account_key = (
        str(vpa_user.user_id)
        if vpa_user is not None
        else (normalized_login_id or "vpa_default")
    )

    remaining = get_vpa_cooldown_remaining(account_key)
    if remaining > 0:
        logger.warning(
            "VPA login blocked by active cooldown",
            extra={
                "account_key": account_key,
                "cooldown_remaining_seconds": remaining,
                "path": path,
            },
        )
        return VPAAuthResult(
            authenticated=False,
            user=None,
            cooldown_remaining_seconds=remaining,
            error_code="cooldown_active",
            message=f"Too many attempts. Please wait {remaining} second(s) before trying again.",
        )

    if len(passcode) != passcode_length:
        verify_dummy_passcode(passcode or "invalid")
        cooldown_seconds = trigger_vpa_cooldown(account_key)
        if vpa_user is not None:
            record_denied_access(
                user=vpa_user,
                path=path,
                method="POST",
                reason=f"VPA login failed: passcode must be exactly {passcode_length} characters.",
            )
        return VPAAuthResult(
            authenticated=False,
            user=None,
            cooldown_remaining_seconds=cooldown_seconds,
            error_code="invalid_length",
            message=f"Invalid passcode. Please wait {cooldown_seconds} seconds before trying again.",
        )

    if vpa_user is None:
        verify_dummy_passcode(passcode)
        cooldown_seconds = trigger_vpa_cooldown(account_key)
        return VPAAuthResult(
            authenticated=False,
            user=None,
            cooldown_remaining_seconds=cooldown_seconds,
            error_code="invalid_passcode",
            message=f"Invalid passcode. Please wait {cooldown_seconds} seconds before trying again.",
        )

    if not verify_passcode(passcode, vpa_user.passcode_hash):
        cooldown_seconds = trigger_vpa_cooldown(account_key)
        record_denied_access(
            user=vpa_user,
            path=path,
            method="POST",
            reason="VPA login failed: passcode mismatch.",
        )
        return VPAAuthResult(
            authenticated=False,
            user=None,
            cooldown_remaining_seconds=cooldown_seconds,
            error_code="invalid_passcode",
            message=f"Invalid passcode. Please wait {cooldown_seconds} seconds before trying again.",
        )

    clear_vpa_cooldown(account_key)
    return VPAAuthResult(
        authenticated=True,
        user=vpa_user,
        cooldown_remaining_seconds=0,
        error_code="",
        message="",
    )
