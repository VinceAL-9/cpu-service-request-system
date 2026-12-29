"""Shared IF-011 administrative approval queue services (FR-048, FR-050..FR-054, FR-056, NFR-016)."""

import logging

from django.db import DatabaseError, transaction
from django.db.models import QuerySet

from core.models import (
    PRIORITY_RANK_MAP,
    AuditLogEntry,
    EscalationLevel,
    Notification,
    PriorityLevel,
    ServiceRequest,
    Task,
    Unit,
    UserAccount,
)

logger = logging.getLogger(__name__)

APPROVAL_NOT_SAVED_MESSAGE = "Approval not saved. Try again."
DECLINE_REASON_MAX_LENGTH = 500
DECLINE_REASON_REQUIRED_MESSAGE = "Please enter a decline reason."
DECLINE_REASON_TOO_LONG_MESSAGE = "Decline reason must be at most 500 characters."
DECLINE_NOT_SAVED_MESSAGE = "Decline not saved. Try again."
REJECTION_REASON_MAX_LENGTH = 300
REJECTION_REASON_REQUIRED_MESSAGE = "Please enter a rejection reason."
REJECTION_REASON_TOO_LONG_MESSAGE = "Rejection reason must be at most 300 characters."
REJECTION_NOT_SAVED_MESSAGE = "Rejection not saved. Try again."

_IF011_DECISION_ROLES = frozenset({UserAccount.Role.VPA, UserAccount.Role.UNIT_DIRECTOR})


class EscalatedRequestError(Exception):
    """Domain or persistence error raised when approving or declining an escalated request-task fails (FR-048, FR-050)."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


class TaskPriorityOverrideError(Exception):
    """Domain or persistence error raised when overriding an open task's layered SLA priority fails (FR-074)."""

    def __init__(
        self,
        error_code: str,
        message: str,
        *,
        field_errors: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.field_errors: dict[str, str] = dict(field_errors or {})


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


def _resolve_unit_staff_recipient(unit_id: int | None) -> UserAccount | None:
    """Return active Unit Secretary (or Supervisor fallback) for IF-013 decision notifications."""
    if unit_id is None:
        return None
    unit = (
        Unit.objects.select_related("secretary", "supervisor")
        .filter(unit_id=unit_id)
        .first()
    )
    if unit is None:
        return None
    for candidate in (unit.secretary, unit.supervisor):
        if (
            candidate is not None
            and candidate.role == UserAccount.Role.UNIT_STAFF
            and candidate.is_active
            and candidate.account_status == UserAccount.AccountStatus.ACTIVE
        ):
            return candidate
    return None


def approve_escalated_request(
    *,
    actor: UserAccount,
    request_id: int,
) -> tuple[ServiceRequest, Task | None]:
    """Approve an escalated FOR APPROVAL request-task on IF-011 for Unit Director or VPA (FR-050, FR-075)."""
    if actor.role not in _IF011_DECISION_ROLES:
        raise EscalatedRequestError(
            "invalid_actor",
            "Only Unit Director or VPA accounts may approve escalated requests.",
        )

    try:
        with transaction.atomic():
            service_request = (
                ServiceRequest.objects.select_for_update()
                .filter(request_id=request_id)
                .first()
            )
            if service_request is None:
                raise EscalatedRequestError("not_found", "Service request not found.")
            if service_request.status != ServiceRequest.Status.FOR_APPROVAL:
                raise EscalatedRequestError(
                    "invalid_state",
                    "Only FOR APPROVAL requests can be approved.",
                )
            if (
                actor.role == UserAccount.Role.UNIT_DIRECTOR
                and service_request.escalation_level == EscalationLevel.VPA
            ):
                raise EscalatedRequestError(
                    "invalid_state",
                    "This request has been escalated to the VPA.",
                )

            task = (
                Task.objects.select_for_update()
                .filter(request_id=service_request.request_id)
                .first()
            )
            service_request.status = ServiceRequest.Status.PROCESSED
            service_request.escalation_level = EscalationLevel.NONE
            service_request.save(update_fields=["status", "escalation_level"])

            if task is not None and task.status == Task.Status.AWAITING_APPROVAL:
                task.status = Task.Status.PENDING
                task.escalation_level = EscalationLevel.NONE
                task.save(update_fields=["status", "escalation_level"])

            new_val = (
                f"{ServiceRequest.Status.PROCESSED} / Task #{task.task_id} ({task.status})"
                if task is not None
                else ServiceRequest.Status.PROCESSED
            )
            AuditLogEntry.objects.create(
                action=_decision_audit_action(actor),
                old_value=ServiceRequest.Status.FOR_APPROVAL,
                new_value=new_val[:500],
                reason=f"{actor.role} approved escalated request {service_request.request_number}"[:300],
                user=actor,
                request=service_request,
            )

            recipient = _resolve_unit_staff_recipient(service_request.unit_id)
            if recipient is not None:
                Notification.objects.create(
                    message=(
                        f"{service_request.request_number} approved by {actor.role} "
                        "and released to Pending."
                    )[:200],
                    user=recipient,
                    request=service_request,
                )
    except EscalatedRequestError:
        raise
    except DatabaseError as exc:
        logger.exception(
            "Failed to approve escalated request",
            extra={"request_id": request_id, "actor_id": actor.user_id},
        )
        raise EscalatedRequestError("save_failed", APPROVAL_NOT_SAVED_MESSAGE) from exc

    return service_request, task


def decline_escalated_request(
    *,
    actor: UserAccount,
    request_id: int,
    decline_reason: str,
) -> tuple[ServiceRequest, Task | None]:
    """Decline an escalated FOR APPROVAL request-task with mandatory reason for Unit Director or VPA (FR-048, FR-075)."""
    if actor.role not in _IF011_DECISION_ROLES:
        raise EscalatedRequestError(
            "invalid_actor",
            "Only Unit Director or VPA accounts may decline escalated requests.",
        )

    normalized_reason = (decline_reason or "").strip()
    if not normalized_reason:
        raise EscalatedRequestError("reason_required", DECLINE_REASON_REQUIRED_MESSAGE)
    if len(normalized_reason) > DECLINE_REASON_MAX_LENGTH:
        raise EscalatedRequestError("reason_too_long", DECLINE_REASON_TOO_LONG_MESSAGE)

    try:
        with transaction.atomic():
            service_request = (
                ServiceRequest.objects.select_for_update()
                .filter(request_id=request_id)
                .first()
            )
            if service_request is None:
                raise EscalatedRequestError("not_found", "Service request not found.")
            if service_request.status != ServiceRequest.Status.FOR_APPROVAL:
                raise EscalatedRequestError(
                    "invalid_state",
                    "Only FOR APPROVAL requests can be declined.",
                )
            if (
                actor.role == UserAccount.Role.UNIT_DIRECTOR
                and service_request.escalation_level == EscalationLevel.VPA
            ):
                raise EscalatedRequestError(
                    "invalid_state",
                    "This request has been escalated to the VPA.",
                )

            task = (
                Task.objects.select_for_update()
                .filter(request_id=service_request.request_id)
                .first()
            )
            service_request.status = ServiceRequest.Status.DECLINED
            service_request.decline_reason = normalized_reason
            service_request.escalation_level = EscalationLevel.NONE
            service_request.save(update_fields=["status", "decline_reason", "escalation_level"])

            if task is not None and task.status != Task.Status.DISCARDED:
                task.status = Task.Status.DISCARDED
                task.escalation_level = EscalationLevel.NONE
                task.save(update_fields=["status", "escalation_level"])

            new_val = (
                f"{ServiceRequest.Status.DECLINED} / Task #{task.task_id} ({Task.Status.DISCARDED})"
                if task is not None
                else ServiceRequest.Status.DECLINED
            )
            AuditLogEntry.objects.create(
                action=_decision_audit_action(actor),
                old_value=ServiceRequest.Status.FOR_APPROVAL,
                new_value=new_val[:500],
                reason=normalized_reason[:300],
                user=actor,
                request=service_request,
            )

            recipient = _resolve_unit_staff_recipient(service_request.unit_id)
            if recipient is not None:
                Notification.objects.create(
                    message=(
                        f"{service_request.request_number} declined by {actor.role}: "
                        f"{normalized_reason}"
                    )[:200],
                    user=recipient,
                    request=service_request,
                )
    except EscalatedRequestError:
        raise
    except DatabaseError as exc:
        logger.exception(
            "Failed to decline escalated request",
            extra={"request_id": request_id, "actor_id": actor.user_id},
        )
        raise EscalatedRequestError("save_failed", DECLINE_NOT_SAVED_MESSAGE) from exc

    return service_request, task


def list_escalated_requests_for_level(escalation_level: str) -> QuerySet[ServiceRequest]:
    """Return manually escalated FOR APPROVAL requests with Awaiting Approval tasks for IF-011 (FR-052, NFR-016)."""
    return (
        ServiceRequest.objects.select_related("unit", "task")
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


_PRIORITY_OVERRIDE_ROLES = frozenset(
    {
        UserAccount.Role.UNIT_STAFF,
        UserAccount.Role.UNIT_DIRECTOR,
        UserAccount.Role.VPA,
    }
)


def override_open_task_priority(
    *,
    actor: UserAccount,
    task_id: int,
    priority_level: str,
    reason: str = "",
) -> Task:
    """Override an open task's layered SLA priority for Unit Staff, Unit Director, or VPA with atomic audit logging (FR-074, FR-075)."""
    if actor.role not in _PRIORITY_OVERRIDE_ROLES:
        raise TaskPriorityOverrideError(
            "invalid_actor",
            "Only Unit Staff, Unit Director, or VPA accounts may override task priority.",
        )

    norm_prio = (priority_level or "").strip()
    if norm_prio not in PriorityLevel.values:
        raise TaskPriorityOverrideError(
            "invalid_priority",
            "Please select a valid layered priority level.",
            field_errors={"priority_level": "Please select a valid layered priority level."},
        )

    normalized_reason = (reason or "").strip()
    if len(normalized_reason) > 300:
        raise TaskPriorityOverrideError(
            "reason_too_long",
            "Reason must be at most 300 characters.",
            field_errors={"reason": "Reason must be at most 300 characters."},
        )

    try:
        with transaction.atomic():
            locked_task = (
                Task.objects.select_for_update()
                .select_related("request")
                .filter(task_id=task_id)
                .first()
            )
            if locked_task is None:
                raise TaskPriorityOverrideError("not_found", "Task not found.")

            if actor.role == UserAccount.Role.UNIT_STAFF and (
                actor.unit_id is None or locked_task.request.unit_id != actor.unit_id
            ):
                raise PermissionError("Access denied.")

            if locked_task.status not in (
                Task.Status.PENDING,
                Task.Status.AWAITING_APPROVAL,
                Task.Status.IN_PROGRESS,
            ):
                raise TaskPriorityOverrideError(
                    "invalid_state",
                    "Closed tasks cannot be reprioritized.",
                )

            old_prio = locked_task.priority_level
            locked_task.priority_level = norm_prio
            locked_task.priority_rank = PRIORITY_RANK_MAP[norm_prio]
            locked_task.save(update_fields=["priority_level", "priority_rank"])

            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.PRIORITY_OVERRIDE,
                old_value=old_prio,
                new_value=norm_prio,
                reason=normalized_reason[:300],
                user=actor,
                request=locked_task.request,
            )
    except (TaskPriorityOverrideError, PermissionError):
        raise
    except DatabaseError as exc:
        logger.exception("Failed to override task priority", extra={"task_id": task_id, "actor_id": actor.user_id})
        raise TaskPriorityOverrideError(
            "save_failed",
            "Priority override could not be saved. Try again.",
        ) from exc

    return locked_task
