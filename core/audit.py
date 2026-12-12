"""Centralized transactional audit logging service (FR-042, BR-017, DR-051..DR-055, DR-060, DR-073, DR-074, Figure 8.2)."""

from collections.abc import Callable
from datetime import datetime
import logging
from typing import TypeVar

from django.db import DatabaseError, transaction
from django.utils import timezone

from core.models import AuditLogEntry, ServiceRequest, UserAccount

logger = logging.getLogger(__name__)

T = TypeVar("T")

AUDITED_OPERATIONAL_ACTIONS: frozenset[str] = frozenset(
    {
        AuditLogEntry.Action.STATUS_CHANGE,
        AuditLogEntry.Action.CREW_ASSIGNMENT,
        AuditLogEntry.Action.DATE_CHANGE,
        AuditLogEntry.Action.PRIORITY_OVERRIDE,
        AuditLogEntry.Action.VPA_DECISION,
    }
)

REASON_REQUIRED_ACTIONS: frozenset[str] = frozenset(
    {
        AuditLogEntry.Action.DATE_CHANGE,
        AuditLogEntry.Action.PRIORITY_OVERRIDE,
    }
)

AUDIT_REASON_MAX_LENGTH = 300  # DR-054, DR-060
AUDIT_VALUE_MAX_LENGTH = 500   # DR-052, DR-053


class AuditWriteError(DatabaseError):
    """Raised when an AuditLogEntry cannot be persisted, forcing rollback of the parent transaction (Figure 8.2)."""


def format_audit_timestamp(logged_at: datetime) -> str:
    """Format an audit timestamp as YYYY-MM-DD HH:MM:SS (DR-055)."""
    return timezone.localtime(logged_at).strftime("%Y-%m-%d %H:%M:%S")


def record_audit_entry(
    *,
    actor: UserAccount,
    action: str,
    old_value: str,
    new_value: str,
    reason: str = "",
    service_request: ServiceRequest | None = None,
) -> AuditLogEntry:
    """Write an immutable AuditLogEntry or log an error and raise AuditWriteError to roll back the enclosing transaction (FR-042)."""
    if action not in AuditLogEntry.Action.values:
        raise ValueError(f"Unsupported audit action: {action!r}")

    normalized_new = new_value.strip() if isinstance(new_value, str) else ""
    if not normalized_new:
        raise ValueError("new_value is required for an AuditLogEntry.")

    normalized_old = old_value.strip() if isinstance(old_value, str) else ""
    normalized_reason = reason.strip() if isinstance(reason, str) else ""

    if action in REASON_REQUIRED_ACTIONS and not normalized_reason:
        raise ValueError(f"A non-empty reason is required for {action} audit entries.")
    if len(normalized_reason) > AUDIT_REASON_MAX_LENGTH:
        raise ValueError(f"Audit reason must be at most {AUDIT_REASON_MAX_LENGTH} characters.")

    try:
        return AuditLogEntry.objects.create(
            action=action,
            old_value=normalized_old[:AUDIT_VALUE_MAX_LENGTH],
            new_value=normalized_new[:AUDIT_VALUE_MAX_LENGTH],
            reason=normalized_reason[:AUDIT_REASON_MAX_LENGTH],
            logged_at=timezone.now(),
            user=actor,
            request=service_request,
        )
    except DatabaseError as exc:
        logger.exception(
            "Audit log entry could not be written; rolling back parent transaction",
            extra={
                "actor_id": actor.user_id,
                "action": action,
                "request_id": service_request.request_id if service_request is not None else None,
            },
        )
        raise AuditWriteError("Audit log entry could not be written.") from exc


def run_audited_transaction(
    *,
    actor: UserAccount,
    action: str,
    operation: Callable[[], tuple[T, str, str, ServiceRequest | None]],
    reason: str = "",
) -> tuple[T, AuditLogEntry]:
    """Execute an operational mutation and its AuditLogEntry inside one atomic transaction (FR-042, Figure 8.2).

    `operation` must return `(result, old_value, new_value, service_request)`.
    If writing the AuditLogEntry fails, the entire transaction rolls back and `AuditWriteError` is raised.
    """
    with transaction.atomic():
        result, old_value, new_value, service_request = operation()
        audit_entry = record_audit_entry(
            actor=actor,
            action=action,
            old_value=old_value,
            new_value=new_value,
            reason=reason,
            service_request=service_request,
        )
    return result, audit_entry
