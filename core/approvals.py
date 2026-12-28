"""Shared IF-011 administrative approval queue services (FR-048, FR-050..FR-054, FR-056, NFR-016)."""

import logging

from django.db import DatabaseError, transaction
from django.db.models import QuerySet

from core.models import AuditLogEntry, Notification, ServiceRequest, UserAccount

logger = logging.getLogger(__name__)

APPROVAL_NOT_SAVED_MESSAGE = "Approval not saved. Try again."
REJECTION_REASON_MAX_LENGTH = 300
REJECTION_REASON_REQUIRED_MESSAGE = "Please enter a rejection reason."
REJECTION_REASON_TOO_LONG_MESSAGE = "Rejection reason must be at most 300 characters."
REJECTION_NOT_SAVED_MESSAGE = "Rejection not saved. Try again."

_IF011_DECISION_ROLES = frozenset({UserAccount.Role.VPA, UserAccount.Role.UNIT_DIRECTOR})


class RequesterApprovalError(Exception):
    """Domain or persistence error raised when approving a pending requester fails (FR-053)."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


class RequesterRejectionError(Exception):
    """Domain or persistence error raised when rejecting a pending requester fails (FR-054)."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


def list_pending_requester_registrations() -> QuerySet[UserAccount]:
    """Return active requester accounts awaiting IF-011 approval (FR-052, FR-053, FR-056)."""
    return (
        UserAccount.objects.select_related("office")
        .filter(
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
        )
        .order_by("family_name", "given_name", "user_id")
    )


def enqueue_pending_requester_for_vpa_approval(requester: UserAccount) -> AuditLogEntry:
    """Verify a PENDING requester is queued in IF-011 approval list and write audit entry (FR-056)."""
    if (
        requester.pk is None
        or requester.role != UserAccount.Role.REQUESTER
        or not requester.is_active
        or requester.account_status != UserAccount.AccountStatus.PENDING
    ):
        raise ValueError(
            "Only persisted, active PENDING requester accounts can be queued for approval."
        )

    with transaction.atomic():
        if (
            not list_pending_requester_registrations()
            .filter(user_id=requester.user_id)
            .exists()
        ):
            raise DatabaseError(
                "Pending requester is not visible in IF-011 approval queue."
            )

        return AuditLogEntry.objects.create(
            action=AuditLogEntry.Action.STATUS_CHANGE,
            old_value="",
            new_value=UserAccount.AccountStatus.PENDING,
            reason=f"Submitted requester registration {requester.login_id} to IF-011 approval queue"[
                :300
            ],
            user=requester,
        )


def _decision_audit_action(actor: UserAccount) -> str:
    return (
        AuditLogEntry.Action.VPA_DECISION
        if actor.role == UserAccount.Role.VPA
        else AuditLogEntry.Action.DIRECTOR_DECISION
    )


def approve_pending_requester(
    *,
    actor: UserAccount,
    user_id: int,
) -> UserAccount:
    """Approve a PENDING requester registration atomically for VPA or Unit Director (FR-053)."""
    if actor.role not in _IF011_DECISION_ROLES:
        raise RequesterApprovalError(
            "invalid_actor",
            "Only VPA or Unit Director accounts may approve registrations.",
        )

    try:
        with transaction.atomic():
            requester = UserAccount.objects.select_for_update().filter(user_id=user_id).first()
            if requester is None:
                raise RequesterApprovalError("not_found", "Requester account not found.")
            if (
                requester.role != UserAccount.Role.REQUESTER
                or requester.account_status != UserAccount.AccountStatus.PENDING
            ):
                raise RequesterApprovalError(
                    "invalid_state",
                    "Only PENDING requester registrations can be approved.",
                )
            requester.account_status = UserAccount.AccountStatus.ACTIVE
            requester.rejection_reason = ""
            requester.save(update_fields=["account_status", "rejection_reason"])
            AuditLogEntry.objects.create(
                action=_decision_audit_action(actor),
                old_value=UserAccount.AccountStatus.PENDING,
                new_value=UserAccount.AccountStatus.ACTIVE,
                reason=f"Approved requester {requester.login_id}"[:300],
                user=actor,
            )
    except RequesterApprovalError:
        raise
    except DatabaseError as exc:
        logger.exception("Failed to approve requester", extra={"user_id": user_id, "actor_id": actor.user_id})
        raise RequesterApprovalError("save_failed", APPROVAL_NOT_SAVED_MESSAGE) from exc
    return requester


def reject_pending_requester(
    *,
    actor: UserAccount,
    user_id: int,
    rejection_reason: str,
) -> UserAccount:
    """Reject a PENDING requester registration with mandatory reason for VPA or Unit Director (FR-054)."""
    if actor.role not in _IF011_DECISION_ROLES:
        raise RequesterRejectionError(
            "invalid_actor",
            "Only VPA or Unit Director accounts may reject registrations.",
        )

    normalized_reason = (rejection_reason or "").strip()
    if not normalized_reason:
        raise RequesterRejectionError("reason_required", REJECTION_REASON_REQUIRED_MESSAGE)
    if len(normalized_reason) > REJECTION_REASON_MAX_LENGTH:
        raise RequesterRejectionError("reason_too_long", REJECTION_REASON_TOO_LONG_MESSAGE)

    try:
        with transaction.atomic():
            requester = UserAccount.objects.select_for_update().filter(user_id=user_id).first()
            if requester is None:
                raise RequesterRejectionError("not_found", "Requester account not found.")
            if (
                requester.role != UserAccount.Role.REQUESTER
                or requester.account_status != UserAccount.AccountStatus.PENDING
            ):
                raise RequesterRejectionError(
                    "invalid_state",
                    "Only PENDING requester registrations can be rejected.",
                )
            requester.account_status = UserAccount.AccountStatus.REJECTED
            requester.rejection_reason = normalized_reason
            requester.save(update_fields=["account_status", "rejection_reason"])
            AuditLogEntry.objects.create(
                action=_decision_audit_action(actor),
                old_value=UserAccount.AccountStatus.PENDING,
                new_value=UserAccount.AccountStatus.REJECTED,
                reason=normalized_reason[:300],
                user=actor,
            )
    except RequesterRejectionError:
        raise
    except DatabaseError as exc:
        logger.exception("Failed to reject requester", extra={"user_id": user_id, "actor_id": actor.user_id})
        raise RequesterRejectionError("save_failed", REJECTION_NOT_SAVED_MESSAGE) from exc
    return requester


def list_escalated_requests_for_level(escalation_level: str) -> QuerySet[ServiceRequest]:
    """Return manually escalated FOR APPROVAL requests with Awaiting Approval tasks for IF-011 (FR-052)."""
    return (
        ServiceRequest.objects.select_related("unit", "office", "building", "task")
        .filter(
            status=ServiceRequest.Status.FOR_APPROVAL,
            escalation_level=escalation_level,
        )
        .order_by("-submitted_at", "-request_id")
    )


def notify_active_vpas(*, service_request: ServiceRequest, message: str) -> int:
    """Create in-system Notification alerts for all active VPA accounts within the caller's transaction (FR-078)."""
    vpa_users = list(
        UserAccount.objects.filter(
            role=UserAccount.Role.VPA,
            is_active=True,
            account_status=UserAccount.AccountStatus.ACTIVE,
        ).order_by("user_id")
    )
    clipped = message[:200]
    for vpa_user in vpa_users:
        Notification.objects.create(
            message=clipped,
            user=vpa_user,
            request=service_request,
        )
    return len(vpa_users)
