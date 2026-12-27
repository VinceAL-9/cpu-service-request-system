"""VPA domain services (SRS v3.1: FR-047..FR-054, FR-079, NFR-014, NFR-016, NFR-017)."""

from dataclasses import dataclass
import logging
from typing import TypedDict

from django.db import DatabaseError, IntegrityError, transaction
from django.db.models import Avg, Count, QuerySet
from django.utils import timezone

from core.approvals import (
    APPROVAL_NOT_SAVED_MESSAGE,
    REJECTION_NOT_SAVED_MESSAGE,
    REJECTION_REASON_MAX_LENGTH,
    REJECTION_REASON_REQUIRED_MESSAGE,
    REJECTION_REASON_TOO_LONG_MESSAGE,
    RequesterApprovalError,
    RequesterRejectionError,
    approve_pending_requester,
    list_escalated_requests_for_level,
    list_pending_requester_registrations,
    reject_pending_requester,
)
from core.auth import (
    AuthResult,
    authenticate_account_with_cooldown,
)
from core.models import (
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

UNIT_NAME_MAX_LENGTH = 80
UNIT_REQUEST_FORM_DETAILS_MAX_LENGTH = 2000

UNIT_ALREADY_EXISTS_MESSAGE = "Unit Already Exists"
INVALID_VALUES_MESSAGE = "Invalid Values"
DECLINE_REASON_MAX_LENGTH = 500
DECLINE_REASON_REQUIRED_MESSAGE = "Please enter a decline reason."
DECLINE_REASON_TOO_LONG_MESSAGE = "Decline reason must be at most 500 characters."
DECLINE_NOT_SAVED_MESSAGE = "Decline not saved. Try again."

VPAAuthResult = AuthResult


class UnitRegistrationError(Exception):
    """Domain validation error raised when unit management fails (FR-049)."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


class EscalatedRequestError(Exception):
    """Domain or persistence error raised when approving/declining an escalated request fails (FR-048, FR-050)."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


def authenticate_vpa_passcode(
    *,
    passcode: str,
    login_id: str | None = None,
    path: str = "/vpa/login/",
) -> AuthResult:
    """Authenticate an active VPA account with Employee ID + dynamic passcode and 5s cooldown (FR-047, NFR-014, NFR-017)."""
    normalized_login_id = (login_id or "").strip()
    return authenticate_account_with_cooldown(
        login_id=normalized_login_id,
        passcode=passcode,
        allowed_roles=frozenset({UserAccount.Role.VPA}),
        path=path,
        label="VPA login",
    )


def get_eligible_unit_staff() -> QuerySet[UserAccount]:
    """Return active Unit Secretary or Supervisor accounts eligible to lead a unit (FR-049)."""
    return UserAccount.objects.filter(
        role=UserAccount.Role.UNIT_STAFF,
        is_active=True,
        account_status=UserAccount.AccountStatus.ACTIVE,
    ).order_by("family_name", "given_name", "user_id")


def list_registered_units() -> QuerySet[Unit]:
    """Return registered service units ordered alphabetically (FR-049)."""
    return Unit.objects.select_related("supervisor", "secretary").order_by("name", "unit_id")


def list_pending_requesters() -> QuerySet[UserAccount]:
    """Return active PENDING requester registrations (FR-052, FR-053)."""
    return list_pending_requester_registrations()


def list_vpa_escalated_approvals() -> QuerySet[ServiceRequest]:
    """Return FOR APPROVAL requests escalated to the VPA (FR-052)."""
    return list_escalated_requests_for_level(EscalationLevel.VPA)


def register_unit(
    *,
    vpa_user: UserAccount,
    name: str,
    supervisor: UserAccount,
    secretary: UserAccount | None = None,
    supervision_group: str = Unit.SupervisionGroup.UNDER_DIRECTOR,
    request_form_details: str,
) -> Unit:
    """Register a new Service Unit without budget limits and write a Unit management audit entry (FR-049)."""
    if vpa_user.role != UserAccount.Role.VPA:
        raise UnitRegistrationError("invalid_actor", "Only VPA accounts may register service units.")

    normalized_name = (name or "").strip()
    normalized_details = (request_form_details or "").strip()
    if (
        not normalized_name
        or len(normalized_name) > UNIT_NAME_MAX_LENGTH
        or not normalized_details
        or len(normalized_details) > UNIT_REQUEST_FORM_DETAILS_MAX_LENGTH
        or supervision_group not in Unit.SupervisionGroup.values
        or supervisor is None
        or supervisor.role != UserAccount.Role.UNIT_STAFF
        or not supervisor.is_active
        or supervisor.account_status != UserAccount.AccountStatus.ACTIVE
    ):
        raise UnitRegistrationError("invalid_values", INVALID_VALUES_MESSAGE)

    if secretary is not None and (
        secretary.role != UserAccount.Role.UNIT_STAFF
        or not secretary.is_active
        or secretary.account_status != UserAccount.AccountStatus.ACTIVE
    ):
        raise UnitRegistrationError("invalid_values", INVALID_VALUES_MESSAGE)

    if Unit.objects.filter(name__iexact=normalized_name).exists():
        raise UnitRegistrationError("duplicate_unit", UNIT_ALREADY_EXISTS_MESSAGE)

    try:
        with transaction.atomic():
            unit = Unit.objects.create(
                name=normalized_name,
                supervision_group=supervision_group,
                request_form_details=normalized_details,
                is_active=True,
                supervisor=supervisor,
                secretary=secretary,
            )
            if supervisor.unit_id is None:
                supervisor.unit = unit
                supervisor.save(update_fields=["unit"])
            if secretary is not None and secretary.unit_id is None:
                secretary.unit = unit
                secretary.save(update_fields=["unit"])
            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.UNIT_MANAGEMENT,
                old_value="",
                new_value=f"Registered unit {unit.name} ({unit.supervision_group})"[:500],
                reason="Unit registered by VPA (FR-049)",
                user=vpa_user,
            )
    except IntegrityError as exc:
        raise UnitRegistrationError("duplicate_unit", UNIT_ALREADY_EXISTS_MESSAGE) from exc
    except DatabaseError as exc:
        logger.exception("Failed to register unit", extra={"vpa_user_id": vpa_user.user_id})
        raise UnitRegistrationError("save_failed", INVALID_VALUES_MESSAGE) from exc

    return unit


def update_unit(
    *,
    vpa_user: UserAccount,
    unit_id: int,
    name: str,
    supervisor: UserAccount,
    secretary: UserAccount | None = None,
    supervision_group: str = Unit.SupervisionGroup.UNDER_DIRECTOR,
    request_form_details: str,
    is_active: bool = True,
) -> Unit:
    """Update a Service Unit without hard deletion and write a Unit management audit entry (FR-049)."""
    if vpa_user.role != UserAccount.Role.VPA:
        raise UnitRegistrationError("invalid_actor", "Only VPA accounts may update service units.")

    normalized_name = (name or "").strip()
    normalized_details = (request_form_details or "").strip()
    if (
        not normalized_name
        or len(normalized_name) > UNIT_NAME_MAX_LENGTH
        or not normalized_details
        or len(normalized_details) > UNIT_REQUEST_FORM_DETAILS_MAX_LENGTH
        or supervision_group not in Unit.SupervisionGroup.values
        or supervisor is None
        or supervisor.role != UserAccount.Role.UNIT_STAFF
        or not supervisor.is_active
        or supervisor.account_status != UserAccount.AccountStatus.ACTIVE
    ):
        raise UnitRegistrationError("invalid_values", INVALID_VALUES_MESSAGE)

    if secretary is not None and (
        secretary.role != UserAccount.Role.UNIT_STAFF
        or not secretary.is_active
        or secretary.account_status != UserAccount.AccountStatus.ACTIVE
    ):
        raise UnitRegistrationError("invalid_values", INVALID_VALUES_MESSAGE)

    if Unit.objects.filter(name__iexact=normalized_name).exclude(unit_id=unit_id).exists():
        raise UnitRegistrationError("duplicate_unit", UNIT_ALREADY_EXISTS_MESSAGE)

    try:
        with transaction.atomic():
            unit = Unit.objects.select_for_update().filter(unit_id=unit_id).first()
            if unit is None:
                raise UnitRegistrationError("not_found", "Service unit not found.")
            old_value = f"{unit.name} ({unit.supervision_group}, active={unit.is_active})"
            unit.name = normalized_name
            unit.supervision_group = supervision_group
            unit.supervisor = supervisor
            unit.secretary = secretary
            unit.request_form_details = normalized_details
            unit.is_active = bool(is_active)
            unit.save(
                update_fields=[
                    "name",
                    "supervision_group",
                    "supervisor",
                    "secretary",
                    "request_form_details",
                    "is_active",
                ]
            )
            if supervisor.unit_id is None:
                supervisor.unit = unit
                supervisor.save(update_fields=["unit"])
            if secretary is not None and secretary.unit_id is None:
                secretary.unit = unit
                secretary.save(update_fields=["unit"])
            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.UNIT_MANAGEMENT,
                old_value=old_value[:500],
                new_value=f"{unit.name} ({unit.supervision_group}, active={unit.is_active})"[:500],
                reason="Unit updated by VPA (FR-049)",
                user=vpa_user,
            )
    except UnitRegistrationError:
        raise
    except IntegrityError as exc:
        raise UnitRegistrationError("duplicate_unit", UNIT_ALREADY_EXISTS_MESSAGE) from exc
    except DatabaseError as exc:
        logger.exception("Failed to update unit", extra={"vpa_user_id": vpa_user.user_id, "unit_id": unit_id})
        raise UnitRegistrationError("save_failed", INVALID_VALUES_MESSAGE) from exc

    return unit


def set_unit_active_status(
    *,
    vpa_user: UserAccount,
    unit_id: int,
    is_active: bool | None = None,
) -> Unit:
    """Soft-deactivate or reactivate a Service Unit (never hard-delete) with atomic audit logging (FR-049)."""
    if vpa_user.role != UserAccount.Role.VPA:
        raise UnitRegistrationError("invalid_actor", "Only VPA accounts may update service units.")

    try:
        with transaction.atomic():
            unit = Unit.objects.select_for_update().filter(unit_id=unit_id).first()
            if unit is None:
                raise UnitRegistrationError("not_found", "Service unit not found.")
            old_active = unit.is_active
            new_active = (not old_active) if is_active is None else bool(is_active)
            unit.is_active = new_active
            unit.save(update_fields=["is_active"])
            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.UNIT_MANAGEMENT,
                old_value=f"{unit.name} (active={old_active})"[:500],
                new_value=f"{unit.name} (active={new_active})"[:500],
                reason=(
                    "Unit reactivated by VPA (FR-049)"
                    if new_active
                    else "Unit soft-deactivated by VPA (FR-049)"
                ),
                user=vpa_user,
            )
    except UnitRegistrationError:
        raise
    except DatabaseError as exc:
        logger.exception("Failed to toggle unit active status", extra={"vpa_user_id": vpa_user.user_id, "unit_id": unit_id})
        raise UnitRegistrationError("save_failed", INVALID_VALUES_MESSAGE) from exc

    return unit


class UnitViewTaskRow(TypedDict):
    """PII-free task row projection for VPA Performance View (FR-051, NFR-016)."""

    task_id: int
    request_id: int
    request_number: str
    description: str
    priority_level: str
    priority_rank: int
    status: str
    planned_start: object
    planned_end: object
    actual_start: object
    actual_finish: object
    delay_days: int | None
    actual_duration_days: object
    satisfaction_rating: int | None
    request_status: str
    submitted_at: object


def get_vpa_unit_view_data(unit_id: int, *, limit: int = 50, offset: int = 0) -> dict[str, object] | None:
    """Return PII-free monitoring metrics and rows for a Service Unit (FR-051, NFR-012, NFR-016)."""
    unit = (
        Unit.objects.only("unit_id", "name", "supervision_group", "is_active")
        .filter(unit_id=unit_id)
        .first()
    )
    if unit is None:
        return None

    request_counts = dict(
        ServiceRequest.objects.filter(unit_id=unit_id)
        .values_list("status")
        .annotate(cnt=Count("request_id"))
    )
    task_qs = Task.objects.filter(request__unit_id=unit_id)
    task_counts = dict(task_qs.values_list("status").annotate(cnt=Count("task_id")))
    priority_counts = dict(task_qs.values_list("priority_level").annotate(cnt=Count("task_id")))
    aggregates = task_qs.aggregate(
        avg_delay_days=Avg("delay_days"),
        avg_rating=Avg("satisfaction_rating"),
    )

    total_requests = sum(request_counts.values())
    total_tasks = sum(task_counts.values())
    rows: list[UnitViewTaskRow] = [
        {
            "task_id": row["task_id"],
            "request_id": row["request_id"],
            "request_number": row["request__request_number"],
            "description": row["description"],
            "priority_level": row["priority_level"],
            "priority_rank": row["priority_rank"],
            "status": row["status"],
            "planned_start": row["planned_start"],
            "planned_end": row["planned_end"],
            "actual_start": row["actual_start"],
            "actual_finish": row["actual_finish"],
            "delay_days": row["delay_days"],
            "actual_duration_days": row["actual_duration_days"],
            "satisfaction_rating": row["satisfaction_rating"],
            "request_status": row["request__status"],
            "submitted_at": row["request__submitted_at"],
        }
        for row in task_qs.order_by("-priority_rank", "planned_start", "task_id").values(
            "task_id",
            "request_id",
            "request__request_number",
            "description",
            "priority_level",
            "priority_rank",
            "status",
            "planned_start",
            "planned_end",
            "actual_start",
            "actual_finish",
            "delay_days",
            "actual_duration_days",
            "satisfaction_rating",
            "request__status",
            "request__submitted_at",
        )[offset : offset + limit]
    ]

    return {
        "unit": unit,
        "total_requests": total_requests,
        "total_tasks": total_tasks,
        "request_status_counts": [
            {"status": status, "count": request_counts.get(status, 0)}
            for status in ServiceRequest.Status.values
        ],
        "task_status_counts": [
            {"status": status, "count": task_counts.get(status, 0)}
            for status in Task.Status.values
        ],
        "priority_counts": [
            {"priority": level, "count": priority_counts.get(level, 0)}
            for level in PriorityLevel.values
        ],
        "avg_delay_days": aggregates["avg_delay_days"],
        "avg_rating": aggregates["avg_rating"],
        "tasks": rows,
    }


def _get_unit_recipient(service_request: ServiceRequest) -> UserAccount | None:
    if service_request.unit_id is None:
        return None
    unit = (
        Unit.objects.select_related("secretary", "supervisor")
        .filter(unit_id=service_request.unit_id)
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


def approve_requester_registration(
    *,
    vpa_user: UserAccount,
    user_id: int,
) -> UserAccount:
    """Approve a PENDING requester registration atomically via shared IF-011 service (FR-053)."""
    if vpa_user.role != UserAccount.Role.VPA:
        raise RequesterApprovalError("invalid_actor", "Only VPA accounts may approve registrations.")
    return approve_pending_requester(actor=vpa_user, user_id=user_id)


def reject_requester_registration(
    *,
    vpa_user: UserAccount,
    user_id: int,
    rejection_reason: str,
) -> UserAccount:
    """Reject a PENDING requester registration with mandatory reason via shared IF-011 service (FR-054)."""
    if vpa_user.role != UserAccount.Role.VPA:
        raise RequesterRejectionError("invalid_actor", "Only VPA accounts may reject registrations.")
    return reject_pending_requester(actor=vpa_user, user_id=user_id, rejection_reason=rejection_reason)


def approve_escalated_request(
    *,
    vpa_user: UserAccount,
    request_id: int,
) -> tuple[ServiceRequest, Task | None]:
    """Approve an escalated FOR APPROVAL request-task on behalf of the VPA (FR-050)."""
    if vpa_user.role != UserAccount.Role.VPA:
        raise EscalatedRequestError("invalid_actor", "Only VPA accounts may approve escalated requests.")

    try:
        with transaction.atomic():
            service_request = ServiceRequest.objects.select_for_update().filter(request_id=request_id).first()
            if service_request is None:
                raise EscalatedRequestError("not_found", "Service request not found.")
            if service_request.status != ServiceRequest.Status.FOR_APPROVAL:
                raise EscalatedRequestError("invalid_state", "Only FOR APPROVAL requests can be approved.")
            task = Task.objects.select_for_update().filter(request_id=service_request.request_id).first()
            service_request.status = ServiceRequest.Status.PROCESSED
            service_request.escalation_level = EscalationLevel.NONE
            service_request.save(update_fields=["status", "escalation_level"])
            if task is not None and task.status == Task.Status.AWAITING_APPROVAL:
                task.status = Task.Status.PENDING
                task.escalation_level = EscalationLevel.NONE
                task.save(update_fields=["status", "escalation_level"])
            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.VPA_DECISION,
                old_value=ServiceRequest.Status.FOR_APPROVAL,
                new_value=ServiceRequest.Status.PROCESSED,
                reason=f"VPA approved escalated request {service_request.request_number}"[:300],
                user=vpa_user,
                request=service_request,
            )
            recipient = _get_unit_recipient(service_request)
            if recipient is not None:
                Notification.objects.create(
                    message=f"{service_request.request_number} approved by VPA and released to Pending."[:200],
                    user=recipient,
                    request=service_request,
                )
    except EscalatedRequestError:
        raise
    except DatabaseError as exc:
        logger.exception("Failed to approve escalated request", extra={"request_id": request_id})
        raise EscalatedRequestError("save_failed", APPROVAL_NOT_SAVED_MESSAGE) from exc
    return service_request, task


def decline_escalated_request(
    *,
    vpa_user: UserAccount,
    request_id: int,
    decline_reason: str,
) -> tuple[ServiceRequest, Task | None]:
    """Decline an escalated FOR APPROVAL request-task with mandatory reason (FR-048)."""
    if vpa_user.role != UserAccount.Role.VPA:
        raise EscalatedRequestError("invalid_actor", "Only VPA accounts may decline escalated requests.")

    normalized_reason = (decline_reason or "").strip()
    if not normalized_reason:
        raise EscalatedRequestError("reason_required", DECLINE_REASON_REQUIRED_MESSAGE)
    if len(normalized_reason) > DECLINE_REASON_MAX_LENGTH:
        raise EscalatedRequestError("reason_too_long", DECLINE_REASON_TOO_LONG_MESSAGE)

    try:
        with transaction.atomic():
            service_request = ServiceRequest.objects.select_for_update().filter(request_id=request_id).first()
            if service_request is None:
                raise EscalatedRequestError("not_found", "Service request not found.")
            if service_request.status != ServiceRequest.Status.FOR_APPROVAL:
                raise EscalatedRequestError("invalid_state", "Only FOR APPROVAL requests can be declined.")
            task = Task.objects.select_for_update().filter(request_id=service_request.request_id).first()
            service_request.status = ServiceRequest.Status.DECLINED
            service_request.decline_reason = normalized_reason
            service_request.escalation_level = EscalationLevel.NONE
            service_request.save(update_fields=["status", "decline_reason", "escalation_level"])
            if task is not None and task.status == Task.Status.AWAITING_APPROVAL:
                task.status = Task.Status.DISCARDED
                task.escalation_level = EscalationLevel.NONE
                task.save(update_fields=["status", "escalation_level"])
            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.VPA_DECISION,
                old_value=ServiceRequest.Status.FOR_APPROVAL,
                new_value=ServiceRequest.Status.DECLINED,
                reason=normalized_reason[:300],
                user=vpa_user,
                request=service_request,
            )
            recipient = _get_unit_recipient(service_request)
            if recipient is not None:
                Notification.objects.create(
                    message=f"{service_request.request_number} declined by VPA: {normalized_reason}"[:200],
                    user=recipient,
                    request=service_request,
                )
    except EscalatedRequestError:
        raise
    except DatabaseError as exc:
        logger.exception("Failed to decline escalated request", extra={"request_id": request_id})
        raise EscalatedRequestError("save_failed", DECLINE_NOT_SAVED_MESSAGE) from exc
    return service_request, task
