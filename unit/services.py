"""Unit-staff domain services communicating strictly through core models."""

from collections.abc import Iterable
from typing import TypedDict

from datetime import date
from decimal import Decimal, InvalidOperation
import logging

from django.db import DatabaseError, IntegrityError, transaction
from django.db.models import Exists, OuterRef, QuerySet
from django.utils import timezone

from core.approvals import (
    escalate_overtime,
    forward_over_budget_task_to_vpa,
    is_weekend_date,
)
from core.models import (
    AuditLogEntry,
    Building,
    CrewMember,
    Office,
    ServiceRequest,
    Task,
    TaskAssignment,
    Unit,
    UserAccount,
)
from core.notifications import notify_requester_task_finished
from core.routing import generate_next_request_number

logger = logging.getLogger(__name__)

NOT_SENT_TO_VPA_MESSAGE = "Not sent to VPA. Try again."
TASK_NOT_SAVED_MESSAGE = "Task could not be saved. Try again."

PRIORITY_MATRIX: dict[tuple[str, str], int] = {
    (Task.Urgency.URGENT, Task.CostClass.SIGNIFICANT): 4,
    (Task.Urgency.URGENT, Task.CostClass.AFFORDABLE): 3,
    (Task.Urgency.NOT_URGENT, Task.CostClass.SIGNIFICANT): 2,
    (Task.Urgency.NOT_URGENT, Task.CostClass.AFFORDABLE): 1,
}

URGENCY_REQUIRED_MESSAGE = "Urgency is required."
COST_CLASS_REQUIRED_MESSAGE = "Cost class is required."
INVALID_URGENCY_MESSAGE = "Please select a valid urgency level."
INVALID_COST_CLASS_MESSAGE = "Please select a valid cost class."

TASK_DESCRIPTION_MAX_LENGTH = 1000
TASK_MATERIALS_MAX_LENGTH = 500
TASK_COST_MIN = Decimal("0.00")
TASK_COST_MAX = Decimal("10000000.00")

DESCRIPTION_REQUIRED_MESSAGE = "Task description is required."
DESCRIPTION_TOO_LONG_MESSAGE = "Task description must be at most 1,000 characters."
MATERIALS_TOO_LONG_MESSAGE = "Materials must be at most 500 characters."
INVALID_ESTIMATED_COST_MESSAGE = "Estimated cost must be a number of 0 or more."
ESTIMATED_COST_TOO_HIGH_MESSAGE = "Estimated cost must not exceed 10,000,000.00."
INVALID_PLANNED_DATES_MESSAGE = "Planned end cannot be before planned start."
DATE_CHANGE_REASON_MAX_LENGTH = 300
DATE_CHANGE_REASON_REQUIRED_MESSAGE = "Please enter a reason for changing the planned dates."
DATE_CHANGE_REASON_TOO_LONG_MESSAGE = "Reason must be at most 300 characters."


class TaskBudgetForwardingError(Exception):
    """Raised when FR-026 budget routing or VPA forwarding fails."""

    def __init__(
        self,
        error_code: str,
        message: str,
        *,
        task: Task | None = None,
        service_request: ServiceRequest | None = None,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.task = task
        self.service_request = service_request


class TaskPriorityError(Exception):
    """Raised when priority cannot be derived from urgency and cost class"""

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


class TaskRecordingError(Exception):
    """Raised when recording a task from a service request fails validation or persistence (FR-024, FR-042)."""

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


class UnitServiceRequestNotFoundError(LookupError):
    """Raised when a Service Request is not visible to the Unit staff actor."""


class UnitServiceRequestAccessError(PermissionError):
    """Raised when Unit staff attempt to access another Unit's Service Request."""


class TaskOvertimeEscalationError(Exception):
    """Raised when FR-006 weekend overtime escalation to VPA fails."""

    def __init__(
        self,
        error_code: str,
        message: str,
        *,
        task: Task | None = None,
        service_request: ServiceRequest | None = None,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.task = task
        self.service_request = service_request


class TaskRescheduleError(Exception):
    """Raised when rescheduling a task's planned dates fails validation or persistence (FR-006, FR-036)."""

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


class UnitTaskNotFoundError(LookupError):
    """Raised when a Task is not found for the Unit staff actor."""


class UnitTaskAccessError(PermissionError):
    """Raised when Unit staff attempt to access another Unit's Task."""


def derive_priority_level(urgency: str | None, cost_class: str | None) -> int:
    """Derive priority level (1=Low .. 4=Very High) from urgency and cost class (FR-025, BR-007)"""
    field_errors: dict[str, str] = {}

    normalized_urgency = urgency.strip() if isinstance(urgency, str) else ""
    if not normalized_urgency:
        field_errors["urgency"] = URGENCY_REQUIRED_MESSAGE
    elif normalized_urgency not in Task.Urgency.values:
        field_errors["urgency"] = INVALID_URGENCY_MESSAGE

    normalized_cost_class = cost_class.strip() if isinstance(cost_class, str) else ""
    if not normalized_cost_class:
        field_errors["cost_class"] = COST_CLASS_REQUIRED_MESSAGE
    elif normalized_cost_class not in Task.CostClass.values:
        field_errors["cost_class"] = INVALID_COST_CLASS_MESSAGE

    if field_errors:
        raise TaskPriorityError(
            "invalid_priority_inputs",
            next(iter(field_errors.values())),
            field_errors=field_errors,
        )

    return PRIORITY_MATRIX[(normalized_urgency, normalized_cost_class)]


# FR-023: display order of the dashboard groups.
REQUEST_STATUS_ORDER: tuple[str, ...] = (
    ServiceRequest.Status.SUBMITTED,
    ServiceRequest.Status.FOR_VPA_APPROVAL,
    ServiceRequest.Status.PROCESSED,
    ServiceRequest.Status.DECLINED,
)
TASK_STATUS_ORDER: tuple[str, ...] = (
    Task.Status.PENDING,
    Task.Status.AWAITING_APPROVAL,
    Task.Status.IN_PROGRESS,
    Task.Status.FINISHED,
    Task.Status.CONFIRMED,
    Task.Status.DISCARDED,
)


class RequestGroup(TypedDict):
    status: str
    requests: list[ServiceRequest]


class TaskGroup(TypedDict):
    status: str
    tasks: list[Task]


def _ensure_unit_staff(user: UserAccount) -> None:
    if user.role != UserAccount.Role.UNIT_STAFF:
        raise PermissionError(
            "Only Unit Secretary or Supervisor accounts belong to a unit scope."
        )


def get_assigned_unit(user: UserAccount) -> Unit | None:
    """Return the maintenance Unit assigned to a Unit staff member, or None."""
    if user.role != UserAccount.Role.UNIT_STAFF:
        raise PermissionError(
            "Only Unit Secretary or Supervisor accounts belong to a unit scope."
        )
    if user.unit_id is None:
        return None
    return user.unit


def list_unit_tasks(
    user: UserAccount,
    *,
    limit: int | None = None,
    offset: int = 0,
) -> QuerySet[Task]:
    """Return a unit's tasks ordered by priority, then planned start (FR-037, NFR-001)."""
    unit = get_assigned_unit(user)
    if unit is None:
        return Task.objects.none()

    qs = (
        Task.objects.select_related("request")
        .only(
            "task_id",
            "description",
            "urgency",
            "cost_class",
            "priority_level",
            "estimated_total_cost",
            "planned_start",
            "planned_end",
            "actual_start",
            "actual_finish",
            "status",
            "overtime_status",
            "request__request_id",
            "request__request_number",
            "request__unit_id",
        )
        .filter(request__unit_id=unit.unit_id)
        .order_by("-priority_level", "planned_start", "task_id")
    )
    if limit is not None:
        return qs[offset : offset + limit]
    return qs


def list_unit_service_requests(user: UserAccount) -> QuerySet[ServiceRequest]:
    """Return submitted Service Requests routed to the actor's Unit."""
    unit = get_assigned_unit(user)
    if unit is None:
        return ServiceRequest.objects.none()

    return (
        ServiceRequest.objects.select_related("requester", "office", "building", "unit")
        .filter(unit=unit, status=ServiceRequest.Status.SUBMITTED)
        .order_by("submitted_at", "request_id")
    )


def get_unit_service_request(
    user: UserAccount,
    request_id: int,
) -> ServiceRequest:
    """Fetch a Service Request while enforcing Unit-level ownership."""
    service_request = (
        ServiceRequest.objects.select_related("requester", "office", "building", "unit")
        .filter(request_id=request_id)
        .first()
    )
    if service_request is None:
        raise UnitServiceRequestNotFoundError(
            f"Service Request {request_id} does not exist."
        )

    unit = get_assigned_unit(user)
    if unit is None or service_request.unit_id != unit.unit_id:
        raise UnitServiceRequestAccessError(
            "Unit staff may only access requests routed to their own Unit."
        )
    return service_request


def get_unit_task(
    user: UserAccount,
    task_id: int,
) -> Task:
    """Fetch a Task while enforcing Unit-level ownership."""
    task = (
        Task.objects.select_related(
            "request",
            "request__requester",
            "request__office",
            "request__building",
            "request__unit",
        )
        .filter(task_id=task_id)
        .first()
    )
    if task is None:
        raise UnitTaskNotFoundError(f"Task {task_id} does not exist.")

    unit = get_assigned_unit(user)
    if unit is None or task.request.unit_id != unit.unit_id:
        raise UnitTaskAccessError(
            "Unit staff may only access tasks routed to their own Unit."
        )
    return task


def _require_active_unit_staff_for_request(
    actor: UserAccount, service_request: ServiceRequest
) -> Unit:
    """Enforce active Unit staff role and unit ownership over service_request."""
    unit = get_assigned_unit(actor)
    if not actor.is_active or actor.account_status != UserAccount.AccountStatus.ACTIVE:
        raise PermissionError(
            "Only active Unit Secretary or Supervisor accounts may manage unit tasks."
        )
    if unit is None or service_request.unit_id != unit.unit_id:
        raise PermissionError(
            "Unit staff may only manage requests routed to their own unit."
        )
    return unit


def _forward_to_vpa_or_log_failure(
    *,
    actor: UserAccount,
    service_request: ServiceRequest,
    task: Task,
) -> None:
    """Forward an AWAITING APPROVAL task to the VPA, or keep status and log failure (FR-026)."""
    try:
        forward_over_budget_task_to_vpa(
            service_request=service_request,
            task=task,
        )
    except DatabaseError as exc:
        logger.warning(
            "Failed to forward over-budget task to VPA",
            extra={
                "actor_id": actor.user_id,
                "request_id": service_request.request_id,
                "task_id": task.task_id,
            },
        )
        try:
            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.STATUS_CHANGE,
                old_value=Task.Status.AWAITING_APPROVAL,
                new_value=Task.Status.AWAITING_APPROVAL,
                reason=(
                    f"VPA forwarding failed for {service_request.request_number} "
                    f"(Task #{task.task_id}): {NOT_SENT_TO_VPA_MESSAGE}"
                )[:300],
                user=actor,
                request=service_request,
            )
        except DatabaseError:
            logger.exception(
                "Failed to record VPA forwarding failure in audit log",
                extra={
                    "actor_id": actor.user_id,
                    "request_id": service_request.request_id,
                    "task_id": task.task_id,
                },
            )

        raise TaskBudgetForwardingError(
            "vpa_forward_failed",
            NOT_SENT_TO_VPA_MESSAGE,
            task=task,
            service_request=service_request,
        ) from exc


def _escalate_overtime_or_log_failure(
    *,
    actor: UserAccount,
    service_request: ServiceRequest,
    task: Task,
) -> None:
    """Escalate an Awaiting VPA weekend task to the VPA, or keep status and log failure (FR-006, Figure 8.2)."""
    try:
        escalate_overtime(task=task)
    except DatabaseError as exc:
        logger.warning(
            "Failed to escalate weekend overtime task to VPA",
            extra={
                "actor_id": actor.user_id,
                "request_id": service_request.request_id,
                "task_id": task.task_id,
            },
        )
        try:
            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.STATUS_CHANGE,
                old_value=f"Overtime: {Task.OvertimeStatus.AWAITING_VPA}",
                new_value=f"Overtime: {Task.OvertimeStatus.AWAITING_VPA}",
                reason=(
                    f"VPA overtime escalation failed for {service_request.request_number} "
                    f"(Task #{task.task_id}): {NOT_SENT_TO_VPA_MESSAGE}"
                )[:300],
                user=actor,
                request=service_request,
            )
        except DatabaseError:
            logger.exception(
                "Failed to record VPA overtime escalation failure in audit log",
                extra={
                    "actor_id": actor.user_id,
                    "request_id": service_request.request_id,
                    "task_id": task.task_id,
                },
            )

        raise TaskOvertimeEscalationError(
            "overtime_escalation_failed",
            NOT_SENT_TO_VPA_MESSAGE,
            task=task,
            service_request=service_request,
        ) from exc


"""Shared budget routing logic for FR-026 and FR-027"""


def determine_task_budget_status(
    *,
    estimated_total_cost: Decimal,
    budget_limit: Decimal,
) -> Task.Status:
    """Determine initial task status from validated costs (FR-026, FR-027)."""

    # Within or equal to budget (FR-027).
    if estimated_total_cost <= budget_limit:
        return Task.Status.PENDING

    # Exceeds budget (FR-026).
    return Task.Status.AWAITING_APPROVAL


def forward_over_budget_task(*, actor: UserAccount, task: Task) -> Task:
    """Evaluate a task against its unit's budget limit and forward to VPA if exceeded (FR-026)."""
    if task.pk is None:
        raise TaskBudgetForwardingError(
            "task_not_saved", "Task must be saved before budget evaluation"
        )

    service_request = task.request
    unit = _require_active_unit_staff_for_request(actor, service_request)

    try:
        with transaction.atomic():
            locked_task = (
                Task.objects.select_for_update()
                .select_related("request")
                .get(task_id=task.task_id)
            )
            locked_request = locked_task.request
            if locked_request.unit_id != unit.unit_id:
                raise PermissionError(
                    "Unit staff may only manage requests routed to their own unit."
                )

            # Shared budget evaluation (FR-026, FR-027).
            budget_status = determine_task_budget_status(
                estimated_total_cost=locked_task.estimated_total_cost,
                budget_limit=unit.budget_limit,
            )

            # Skip VPA forwarding and preserve the existing task status.
            if budget_status == Task.Status.PENDING:
                return locked_task

            needs_status_update = (
                locked_task.status != Task.Status.AWAITING_APPROVAL
                or locked_request.status != ServiceRequest.Status.FOR_VPA_APPROVAL
            )

            if needs_status_update:
                if locked_task.status not in {
                    Task.Status.PENDING,
                    Task.Status.AWAITING_APPROVAL,
                }:
                    raise TaskBudgetForwardingError(
                        "invalid_task_status",
                        "Only Pending or Awaiting Approval tasks can be forwarded for VPA approval.",
                        task=locked_task,
                        service_request=locked_request,
                    )
                previous_task_status = locked_task.status
                previous_request_status = locked_request.status
                locked_task.status = Task.Status.AWAITING_APPROVAL
                locked_task.save(update_fields=["status"])
                locked_request.status = ServiceRequest.Status.FOR_VPA_APPROVAL
                locked_request.save(update_fields=["status"])
                AuditLogEntry.objects.create(
                    action=AuditLogEntry.Action.STATUS_CHANGE,
                    old_value=f"Request: {previous_request_status}; Task: {previous_task_status}",
                    new_value=(
                        f"Request: {ServiceRequest.Status.FOR_VPA_APPROVAL}; "
                        f"Task: {Task.Status.AWAITING_APPROVAL}"
                    ),
                    reason=(
                        f"Task #{locked_task.task_id} estimated cost PHP {locked_task.estimated_total_cost:.2f} "
                        f"exceeds unit budget limit PHP {unit.budget_limit:.2f}"
                    )[:300],
                    user=actor,
                    request=locked_request,
                )
    except Task.DoesNotExist as exc:
        raise TaskBudgetForwardingError("task_not_found", "Task not found.") from exc
    except (PermissionError, TaskBudgetForwardingError):
        raise
    except DatabaseError as exc:
        logger.exception(
            "Failed to mark over-budget task for VPA approval",
            extra={
                "actor_id": actor.user_id,
                "task_id": task.task_id,
            },
        )
        raise TaskBudgetForwardingError("save_failed", TASK_NOT_SAVED_MESSAGE) from exc

    task.status = locked_task.status
    service_request.status = locked_request.status
    _forward_to_vpa_or_log_failure(
        actor=actor,
        service_request=locked_request,
        task=locked_task,
    )
    return locked_task


def _parse_estimated_total_cost(
    raw_cost: Decimal | int | float | str | None,
) -> Decimal:
    """Parse and validate Task.estimated_total_cost (DR-042, FR-024)."""
    if raw_cost is None or isinstance(raw_cost, bool):
        raise ValueError(INVALID_ESTIMATED_COST_MESSAGE)

    try:
        parsed = (
            raw_cost
            if isinstance(raw_cost, Decimal)
            else Decimal(str(raw_cost).strip())
        )
    except (InvalidOperation, ValueError) as exc:
        raise ValueError(INVALID_ESTIMATED_COST_MESSAGE) from exc

    if not parsed.is_finite() or parsed < TASK_COST_MIN:
        raise ValueError(INVALID_ESTIMATED_COST_MESSAGE)

    exponent = parsed.as_tuple().exponent
    if not isinstance(exponent, int) or exponent < -2:
        raise ValueError(INVALID_ESTIMATED_COST_MESSAGE)

    if parsed > TASK_COST_MAX:
        raise ValueError(ESTIMATED_COST_TOO_HIGH_MESSAGE)

    return parsed.quantize(Decimal("0.01"))


def _record_over_budget_audit_entry(
    *,
    actor: UserAccount,
    service_request: ServiceRequest,
    task: Task,
    unit: Unit,
    old_value: str,
) -> AuditLogEntry:
    """Create the immutable status-change audit entry for an over-budget task (FR-026, FR-042)"""
    return AuditLogEntry.objects.create(
        action=AuditLogEntry.Action.STATUS_CHANGE,
        old_value=old_value,
        new_value=(
            f"Request: {ServiceRequest.Status.FOR_VPA_APPROVAL}; "
            f"Task: {Task.Status.AWAITING_APPROVAL}"
        ),
        reason=(
            f"Task #{task.task_id} estimated cost PHP {task.estimated_total_cost:.2f} "
            f"exceeds unit budget limit PHP {unit.budget_limit:.2f}"
        )[:300],
        user=actor,
        request=service_request,
    )


def record_task_for_request(
    *,
    actor: UserAccount,
    service_request: ServiceRequest,
    description: str,
    urgency: str | None,
    cost_class: str | None,
    estimated_total_cost: Decimal | int | float | str | None,
    planned_start: date,
    planned_end: date,
    materials: str = "",
) -> Task:
    """Record a task with derived priority (FR-025) and over-budget VPA forwarding (FR-026, FR-027, FR-042)."""
    unit = _require_active_unit_staff_for_request(actor, service_request)

    if service_request.pk is None:
        raise TaskRecordingError(
            "request_not_saved", "Service request must be saved before creating a task."
        )
    if service_request.status != ServiceRequest.Status.SUBMITTED:
        raise TaskRecordingError(
            "invalid_request_status",
            "Only Submitted service requests can be converted into a task.",
        )

    # FR-025: Derive priority before any DB write; missing urgency or cost_class prevents saving.
    priority_level = derive_priority_level(urgency, cost_class)
    normalized_urgency = urgency.strip()  # type: ignore[union-attr]
    normalized_cost_class = cost_class.strip()  # type: ignore[union-attr]

    field_errors: dict[str, str] = {}
    normalized_description = description.strip() if isinstance(description, str) else ""
    if not normalized_description:
        field_errors["description"] = DESCRIPTION_REQUIRED_MESSAGE
    elif len(normalized_description) > TASK_DESCRIPTION_MAX_LENGTH:
        field_errors["description"] = DESCRIPTION_TOO_LONG_MESSAGE

    normalized_materials = materials.strip() if isinstance(materials, str) else ""
    if len(normalized_materials) > TASK_MATERIALS_MAX_LENGTH:
        field_errors["materials"] = MATERIALS_TOO_LONG_MESSAGE

    quantized_cost: Decimal | None = None
    try:
        quantized_cost = _parse_estimated_total_cost(estimated_total_cost)
    except ValueError as exc:
        field_errors["estimated_total_cost"] = str(exc)

    if (
        not isinstance(planned_start, date)
        or not isinstance(planned_end, date)
        or planned_end < planned_start
    ):
        field_errors["planned_end"] = INVALID_PLANNED_DATES_MESSAGE

    if field_errors:
        raise TaskRecordingError(
            "validation_error",
            next(iter(field_errors.values())),
            field_errors=field_errors,
        )

    assert quantized_cost is not None

    # Determine initial task status using shared budget routing (FR-026, FR-027).
    initial_task_status = determine_task_budget_status(
        estimated_total_cost=quantized_cost,
        budget_limit=unit.budget_limit,
    )

    exceeds_budget = initial_task_status == Task.Status.AWAITING_APPROVAL
    needs_overtime = is_weekend_date(planned_start)
    initial_overtime_status = (
        Task.OvertimeStatus.AWAITING_VPA
        if needs_overtime
        else Task.OvertimeStatus.NOT_NEEDED
    )
    try:
        with transaction.atomic():
            locked_request = ServiceRequest.objects.select_for_update().get(
                request_id=service_request.request_id
            )
            if locked_request.unit_id != unit.unit_id:
                raise PermissionError(
                    "Unit staff may only manage requests routed to their own unit."
                )

            if locked_request.status != ServiceRequest.Status.SUBMITTED:
                raise TaskRecordingError(
                    "invalid_request_status",
                    "Only Submitted service requests can be converted into a task.",
                )
            if Task.objects.filter(request=locked_request).exists():
                raise TaskRecordingError(
                    "duplicate_task",
                    "A task already exists for this service request.",
                )

            task = Task.objects.create(
                description=normalized_description,
                urgency=normalized_urgency,
                cost_class=normalized_cost_class,
                priority_level=priority_level,
                estimated_total_cost=quantized_cost,
                materials=normalized_materials,
                planned_start=planned_start,
                planned_end=planned_end,
                status=initial_task_status,
                overtime_status=initial_overtime_status,
                request=locked_request,
            )

            if exceeds_budget:
                previous_request_status = locked_request.status
                locked_request.status = ServiceRequest.Status.FOR_VPA_APPROVAL
                locked_request.save(update_fields=["status"])
                service_request.status = locked_request.status
                _record_over_budget_audit_entry(
                    actor=actor,
                    service_request=locked_request,
                    task=task,
                    unit=unit,
                    old_value=previous_request_status,
                )
            else:
                AuditLogEntry.objects.create(
                    action=AuditLogEntry.Action.STATUS_CHANGE,
                    old_value="",
                    new_value=f"Task: {Task.Status.PENDING}",
                    reason=(
                        f"Task #{task.task_id} recorded within unit budget limit "
                        f"(priority {priority_level})"
                    )[:300],
                    user=actor,
                    request=locked_request,
                )

            if needs_overtime:
                AuditLogEntry.objects.create(
                    action=AuditLogEntry.Action.STATUS_CHANGE,
                    old_value=f"Overtime: {Task.OvertimeStatus.NOT_NEEDED}",
                    new_value=f"Overtime: {Task.OvertimeStatus.AWAITING_VPA}",
                    reason=(
                        f"Task #{task.task_id} planned start {planned_start.isoformat()} falls on a weekend; "
                        "escalated to VPA for overtime approval"
                    )[:300],
                    user=actor,
                    request=locked_request,
                )
    except ServiceRequest.DoesNotExist as exc:
        raise TaskRecordingError(
            "request_not_found", "Service request not found."
        ) from exc
    except (PermissionError, TaskRecordingError):
        raise
    except (IntegrityError, DatabaseError) as exc:
        logger.exception(
            "Failed to record task and audit log entry",
            extra={
                "actor_id": actor.user_id,
                "requester": service_request.request_id,
            },
        )
        raise TaskRecordingError("save_failed", TASK_NOT_SAVED_MESSAGE) from exc

    if exceeds_budget:
        _forward_to_vpa_or_log_failure(
            actor=actor,
            service_request=locked_request,
            task=task,
        )

    if needs_overtime:
        _escalate_overtime_or_log_failure(
            actor=actor,
            service_request=locked_request,
            task=task,
        )

    return task


def reschedule_task_dates(
    *,
    actor: UserAccount,
    task: Task,
    planned_start: date,
    planned_end: date,
    reason: str,
) -> Task:
    """Update a task's planned dates with mandatory audit reason and weekend overtime sync (FR-006, FR-036, FR-042)."""
    if task.pk is None:
        raise TaskRescheduleError(
            "task_not_saved", "Task must be saved before rescheduling."
        )

    service_request = task.request
    unit = _require_active_unit_staff_for_request(actor, service_request)

    field_errors: dict[str, str] = {}
    if (
        not isinstance(planned_start, date)
        or not isinstance(planned_end, date)
        or planned_end < planned_start
    ):
        field_errors["planned_end"] = INVALID_PLANNED_DATES_MESSAGE

    normalized_reason = reason.strip() if isinstance(reason, str) else ""
    if not normalized_reason:
        field_errors["reason"] = DATE_CHANGE_REASON_REQUIRED_MESSAGE
    elif len(normalized_reason) > DATE_CHANGE_REASON_MAX_LENGTH:
        field_errors["reason"] = DATE_CHANGE_REASON_TOO_LONG_MESSAGE

    if field_errors:
        raise TaskRescheduleError(
            "validation_error",
            next(iter(field_errors.values())),
            field_errors=field_errors,
        )

    should_escalate = False
    try:
        with transaction.atomic():
            locked_task = (
                Task.objects.select_for_update()
                .select_related("request")
                .get(task_id=task.task_id)
            )
            locked_request = locked_task.request
            if locked_request.unit_id != unit.unit_id:
                raise PermissionError(
                    "Unit staff may only manage requests routed to their own unit."
                )

            if locked_task.status not in {
                Task.Status.PENDING,
                Task.Status.AWAITING_APPROVAL,
            }:
                raise TaskRescheduleError(
                    "invalid_task_status",
                    "Only Pending or Awaiting Approval tasks can be rescheduled.",
                )

            old_start = locked_task.planned_start
            old_end = locked_task.planned_end
            old_overtime = locked_task.overtime_status
            overtime_cancelled = False

            if is_weekend_date(planned_start):
                if old_overtime in {
                    Task.OvertimeStatus.NOT_NEEDED,
                    Task.OvertimeStatus.DECLINED,
                }:
                    new_overtime = Task.OvertimeStatus.AWAITING_VPA
                    should_escalate = True
                else:
                    new_overtime = old_overtime
            else:
                if old_overtime == Task.OvertimeStatus.AWAITING_VPA:
                    new_overtime = Task.OvertimeStatus.NOT_NEEDED
                    overtime_cancelled = True
                else:
                    new_overtime = old_overtime

            locked_task.planned_start = planned_start
            locked_task.planned_end = planned_end
            locked_task.overtime_status = new_overtime
            locked_task.save(
                update_fields=["planned_start", "planned_end", "overtime_status"]
            )

            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.DATE_CHANGE,
                old_value=f"Start: {old_start.isoformat()}, End: {old_end.isoformat()}",
                new_value=f"Start: {planned_start.isoformat()}, End: {planned_end.isoformat()}",
                reason=normalized_reason,
                user=actor,
                request=locked_request,
            )

            if overtime_cancelled:
                AuditLogEntry.objects.create(
                    action=AuditLogEntry.Action.STATUS_CHANGE,
                    old_value=f"Overtime: {old_overtime}",
                    new_value=f"Overtime: {new_overtime}",
                    reason=(
                        f"Task #{locked_task.task_id} moved to weekday {planned_start.isoformat()}; "
                        "overtime request cancelled"
                    )[:300],
                    user=actor,
                    request=locked_request,
                )
            elif should_escalate:
                AuditLogEntry.objects.create(
                    action=AuditLogEntry.Action.STATUS_CHANGE,
                    old_value=f"Overtime: {old_overtime}",
                    new_value=f"Overtime: {new_overtime}",
                    reason=(
                        f"Task #{locked_task.task_id} moved to weekend {planned_start.isoformat()}; "
                        "escalated to VPA for overtime approval"
                    )[:300],
                    user=actor,
                    request=locked_request,
                )
    except Task.DoesNotExist as exc:
        raise TaskRescheduleError("task_not_found", "Task not found.") from exc
    except (PermissionError, TaskRescheduleError):
        raise
    except DatabaseError as exc:
        logger.exception(
            "Failed to reschedule task dates",
            extra={
                "actor_id": actor.user_id,
                "task_id": task.task_id,
            },
        )
        raise TaskRescheduleError("save_failed", TASK_NOT_SAVED_MESSAGE) from exc

    task.planned_start = locked_task.planned_start
    task.planned_end = locked_task.planned_end
    task.overtime_status = locked_task.overtime_status

    if should_escalate:
        _escalate_overtime_or_log_failure(
            actor=actor,
            service_request=locked_task.request,
            task=locked_task,
        )

    return locked_task


def list_unit_incoming_requests(
    user: UserAccount,
    *,
    limit: int | None = None,
    offset: int = 0,
) -> list[RequestGroup]:
    """FR-023 / NFR-001: the user's own unit's requests, grouped by status (empty groups left out).

    Scoped strictly to ``user.unit_id`` (DR-062, DR-068). A unit-less account gets an
    empty list rather than a ``unit IS NULL`` query, which would expose unrouted requests.
    """
    _ensure_unit_staff(user)
    if user.unit_id is None:
        return []

    requests = (
        ServiceRequest.objects.select_related("building")
        .only(
            "request_id",
            "request_number",
            "job_type",
            "work_category",
            "other_category_text",
            "room_number",
            "status",
            "submitted_at",
            "unit_id",
            "building__name",
        )
        .filter(unit_id=user.unit_id)
        .order_by("submitted_at", "request_number")
    )
    if limit is not None:
        requests = requests[offset : offset + limit]
    grouped = _group_by_status(requests, REQUEST_STATUS_ORDER)
    return [RequestGroup(status=status, requests=items) for status, items in grouped]


def group_unit_tasks(tasks: Iterable[Task]) -> list[TaskGroup]:
    """FR-023: group already priority-sorted tasks by status, keeping FR-037 order inside each group."""
    grouped = _group_by_status(tasks, TASK_STATUS_ORDER)
    return [TaskGroup(status=status, tasks=items) for status, items in grouped]


def _group_by_status[T: (ServiceRequest, Task)](
    rows: Iterable[T], order: tuple[str, ...]
) -> list[tuple[str, list[T]]]:
    buckets: dict[str, list[T]] = {status: [] for status in order}
    for row in rows:
        buckets.setdefault(row.status, []).append(row)
    return [(status, items) for status, items in buckets.items() if items]


ASSIGNABLE_TASK_STATUSES: tuple[str, ...] = (
    Task.Status.PENDING,
    Task.Status.IN_PROGRESS,
)
ACTIVE_ASSIGNMENT_OPEN_TASK_STATUSES: tuple[str, ...] = (
    Task.Status.PENDING,
    Task.Status.AWAITING_APPROVAL,
    Task.Status.IN_PROGRESS,
)

TASK_ALREADY_FINISHED_MESSAGE = "Cannot assign crew to a Finished task."
TASK_NOT_ASSIGNABLE_MESSAGE = "Task is not open for crew assignment."
CREW_UNAVAILABLE_MESSAGE = "Crew member is unavailable."
CREW_ALREADY_ASSIGNED_MESSAGE = "Already assigned to this task."
CREW_NOT_AVAILABLE_MESSAGE = "Only an AVAILABLE crew member can be assigned."
CREW_EQUAL_OR_HIGHER_PRIORITY_MESSAGE = "Crew member is on a task of equal or higher priority."
RELEASE_REASON_MAX_LENGTH = 300  # DR-050, DR-054
RELEASE_REASON_REQUIRED_MESSAGE = "Please enter a release reason to move an OCCUPIED crew member."
RELEASE_REASON_TOO_LONG_MESSAGE = "Release reason must be at most 300 characters."
ASSIGNMENT_NOT_SAVED_MESSAGE = "Crew assignment could not be saved. Try again."


class CrewAssignmentError(Exception):
    """Domain or persistence error raised when assigning or reassigning a crew member fails (FR-030, FR-031, FR-032)."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


def list_available_unit_crew(user: UserAccount) -> QuerySet[CrewMember]:
    """Return crew members in the actor's unit who are currently AVAILABLE for assignment (FR-029, FR-030)."""
    unit = get_assigned_unit(user)
    if unit is None:
        return CrewMember.objects.none()

    active_assignment = Exists(
        TaskAssignment.objects.filter(
            crew_id=OuterRef("pk"),
            released_at__isnull=True,
            task__status__in=ACTIVE_ASSIGNMENT_OPEN_TASK_STATUSES,
        )
    )
    return (
        CrewMember.objects.filter(unit=unit)
        .exclude(status=CrewMember.Status.UNAVAILABLE)
        .annotate(has_active_assignment=active_assignment)
        .filter(has_active_assignment=False)
        .order_by("full_name", "crew_id")
    )


def list_reassignable_unit_crew(
    user: UserAccount,
    target_task: Task,
) -> QuerySet[TaskAssignment]:
    """Return active assignments of OCCUPIED crew on lower-priority tasks eligible for FR-031 pull."""
    unit = get_assigned_unit(user)
    if unit is None:
        return TaskAssignment.objects.none()

    return (
        TaskAssignment.objects.select_related("crew", "task", "task__request")
        .filter(
            crew__unit=unit,
            released_at__isnull=True,
            task__status__in=ACTIVE_ASSIGNMENT_OPEN_TASK_STATUSES,
            task__priority_level__lt=target_task.priority_level,
        )
        .exclude(crew__status=CrewMember.Status.UNAVAILABLE)
        .exclude(task_id=target_task.task_id)
        .order_by("task__priority_level", "crew__full_name", "assignment_id")
    )


def list_active_task_assignments(task: Task) -> QuerySet[TaskAssignment]:
    """Return active (unreleased) crew assignments for a task."""
    return (
        TaskAssignment.objects.select_related("crew")
        .filter(task=task, released_at__isnull=True)
        .order_by("assigned_at", "assignment_id")
    )


def assign_available_crew_to_task(
    *,
    actor: UserAccount,
    task: Task,
    crew_id: int,
    release_reason: str = "",
) -> TaskAssignment:
    """Atomically assign an AVAILABLE crew member or pull an OCCUPIED crew member onto a higher-priority task (FR-030, FR-031, BR-016, DR-049, DR-050, DR-088, FR-042)."""
    unit = _require_active_unit_staff_for_request(actor, task.request)

    try:
        with transaction.atomic():
            locked_task = (
                Task.objects.select_for_update()
                .select_related("request")
                .filter(task_id=task.task_id)
                .first()
            )
            if locked_task is None:
                raise CrewAssignmentError("task_not_found", "Task not found.")
            if locked_task.request.unit_id != unit.unit_id:
                raise PermissionError(
                    "Unit staff may only assign crew to tasks belonging to their own unit."
                )

            if locked_task.status == Task.Status.FINISHED:
                raise CrewAssignmentError("task_finished", TASK_ALREADY_FINISHED_MESSAGE)
            if locked_task.status not in ASSIGNABLE_TASK_STATUSES:
                raise CrewAssignmentError("invalid_task_status", TASK_NOT_ASSIGNABLE_MESSAGE)

            locked_crew = (
                CrewMember.objects.select_for_update()
                .filter(crew_id=crew_id)
                .first()
            )
            if locked_crew is None:
                raise CrewAssignmentError("crew_not_found", "Crew member not found.")
            if locked_crew.unit_id != unit.unit_id:
                raise PermissionError(
                    "Unit staff may only assign crew members belonging to their own unit."
                )

            if TaskAssignment.objects.filter(
                task=locked_task,
                crew=locked_crew,
                released_at__isnull=True,
            ).exists():
                raise CrewAssignmentError("already_assigned", CREW_ALREADY_ASSIGNED_MESSAGE)

            if locked_crew.status == CrewMember.Status.UNAVAILABLE:
                raise CrewAssignmentError("crew_unavailable", CREW_UNAVAILABLE_MESSAGE)

            active_assignments = list(
                TaskAssignment.objects.select_for_update()
                .select_related("task")
                .filter(
                    crew=locked_crew,
                    released_at__isnull=True,
                    task__status__in=ACTIVE_ASSIGNMENT_OPEN_TASK_STATUSES,
                )
                .order_by("assignment_id")
            )

            now = timezone.now()
            if active_assignments:
                highest_current = max(
                    active_assignments,
                    key=lambda item: item.task.priority_level,
                )
                if locked_task.priority_level <= highest_current.task.priority_level:
                    raise CrewAssignmentError(
                        "equal_or_higher_priority",
                        CREW_EQUAL_OR_HIGHER_PRIORITY_MESSAGE,
                    )

                normalized_reason = (
                    release_reason.strip() if isinstance(release_reason, str) else ""
                )
                if not normalized_reason:
                    raise CrewAssignmentError(
                        "release_reason_required",
                        RELEASE_REASON_REQUIRED_MESSAGE,
                    )
                if len(normalized_reason) > RELEASE_REASON_MAX_LENGTH:
                    raise CrewAssignmentError(
                        "release_reason_too_long",
                        RELEASE_REASON_TOO_LONG_MESSAGE,
                    )

                for old_assignment in active_assignments:
                    old_assignment.released_at = max(now, old_assignment.assigned_at)
                    old_assignment.release_reason = normalized_reason
                    old_assignment.save(update_fields=["released_at", "release_reason"])

                assignment = TaskAssignment.objects.create(
                    task=locked_task,
                    crew=locked_crew,
                    assigned_at=now,
                )
                if locked_crew.status != CrewMember.Status.OCCUPIED:
                    locked_crew.status = CrewMember.Status.OCCUPIED
                    locked_crew.save(update_fields=["status"])

                AuditLogEntry.objects.create(
                    action=AuditLogEntry.Action.CREW_ASSIGNMENT,
                    old_value=(
                        f"Task #{highest_current.task_id} (P{highest_current.task.priority_level}) — "
                        f"Crew #{locked_crew.crew_id} ({locked_crew.full_name}): {CrewMember.Status.OCCUPIED}"
                    )[:500],
                    new_value=(
                        f"Task #{locked_task.task_id} (P{locked_task.priority_level}) — "
                        f"Crew #{locked_crew.crew_id} ({locked_crew.full_name}): {CrewMember.Status.OCCUPIED}"
                    )[:500],
                    reason=normalized_reason,
                    user=actor,
                    request=locked_task.request,
                )
            else:
                previous_crew_status = locked_crew.status
                assignment = TaskAssignment.objects.create(
                    task=locked_task,
                    crew=locked_crew,
                    assigned_at=now,
                )
                locked_crew.status = CrewMember.Status.OCCUPIED
                locked_crew.save(update_fields=["status"])

                AuditLogEntry.objects.create(
                    action=AuditLogEntry.Action.CREW_ASSIGNMENT,
                    old_value=f"Crew #{locked_crew.crew_id} ({locked_crew.full_name}): {previous_crew_status}"[
                        :500
                    ],
                    new_value=(
                        f"Assigned Crew #{locked_crew.crew_id} ({locked_crew.full_name}) "
                        f"to Task #{locked_task.task_id}: {CrewMember.Status.OCCUPIED}"
                    )[:500],
                    reason=(
                        f"Assigned {locked_crew.full_name} to Task #{locked_task.task_id} "
                        f"({locked_task.request.request_number})"
                    )[:300],
                    user=actor,
                    request=locked_task.request,
                )
    except (CrewAssignmentError, PermissionError):
        raise
    except DatabaseError as exc:
        logger.exception(
            "Failed to assign crew member to task",
            extra={
                "actor_id": actor.user_id,
                "task_id": task.task_id,
                "crew_id": crew_id,
            },
        )
        raise CrewAssignmentError("save_failed", ASSIGNMENT_NOT_SAVED_MESSAGE) from exc

    logger.info(
        "Crew member assigned to task",
        extra={
            "actor_id": actor.user_id,
            "task_id": locked_task.task_id,
            "crew_id": locked_crew.crew_id,
            "assignment_id": assignment.assignment_id,
        },
    )
    return assignment


FINISHABLE_TASK_STATUSES: tuple[str, ...] = (
    Task.Status.IN_PROGRESS,
    Task.Status.PENDING,
)
TASK_CANNOT_BE_FINISHED_MESSAGE = "Only Pending or In Progress tasks can be marked Finished."
FINISH_BEFORE_START_MESSAGE = "Finish date cannot be before the start date."
FINISH_DATE_IN_FUTURE_MESSAGE = "Finish date cannot be later than today."
TASK_FINISH_NOT_SAVED_MESSAGE = "Task completion could not be saved. Try again."


class TaskFinishError(Exception):
    """Domain or persistence error raised when marking a task Finished fails (FR-035, FR-033)."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


class TaskFinishResult(TypedDict):
    """Outcome summary returned after marking a task Finished (FR-035, FR-033, DR-088)."""

    task: Task
    released_assignment_ids: list[int]
    released_crew_ids: list[int]
    retained_unavailable_crew_ids: list[int]


def mark_task_finished(
    *,
    actor: UserAccount,
    task: Task,
    actual_finish: date | None = None,
) -> TaskFinishResult:
    """Atomically mark a task Finished with actualFinish validation, set releasedAt on active assignments, and return OCCUPIED crew to AVAILABLE while preserving manual UNAVAILABLE overrides (FR-035, FR-033, DR-047, DR-088, FR-019, FR-042)."""
    unit = _require_active_unit_staff_for_request(actor, task.request)

    released_assignment_ids: list[int] = []
    released_crew_ids: list[int] = []
    retained_unavailable_crew_ids: list[int] = []

    try:
        with transaction.atomic():
            locked_task = (
                Task.objects.select_for_update()
                .select_related("request")
                .filter(task_id=task.task_id)
                .first()
            )
            if locked_task is None:
                raise TaskFinishError("task_not_found", "Task not found.")
            if locked_task.request.unit_id != unit.unit_id:
                raise PermissionError(
                    "Unit staff may only mark tasks belonging to their own unit as Finished."
                )
            if locked_task.status not in FINISHABLE_TASK_STATUSES:
                raise TaskFinishError(
                    "invalid_task_status",
                    TASK_CANNOT_BE_FINISHED_MESSAGE,
                )

            now = timezone.now()
            today = timezone.localdate(now)
            finish_date = actual_finish if actual_finish is not None else today
            if finish_date > today:
                raise TaskFinishError(
                    "finish_in_future",
                    FINISH_DATE_IN_FUTURE_MESSAGE,
                )
            if locked_task.actual_start is not None:
                start_date = timezone.localdate(locked_task.actual_start)
                if finish_date < start_date:
                    raise TaskFinishError(
                        "finish_before_start",
                        FINISH_BEFORE_START_MESSAGE,
                    )

            previous_status = locked_task.status
            locked_task.status = Task.Status.FINISHED
            locked_task.actual_finish = finish_date
            locked_task.save(update_fields=["status", "actual_finish"])

            active_assignments = list(
                TaskAssignment.objects.select_for_update()
                .filter(task=locked_task, released_at__isnull=True)
                .order_by("assignment_id")
            )
            crew_ids: list[int] = []
            for assignment in active_assignments:
                assignment.released_at = max(now, assignment.assigned_at)
                assignment.save(update_fields=["released_at"])
                released_assignment_ids.append(assignment.assignment_id)
                if assignment.crew_id not in crew_ids:
                    crew_ids.append(assignment.crew_id)

            if crew_ids:
                locked_crew_members = list(
                    CrewMember.objects.select_for_update()
                    .filter(crew_id__in=crew_ids)
                    .order_by("crew_id")
                )
                for member in locked_crew_members:
                    if member.status == CrewMember.Status.UNAVAILABLE:
                        retained_unavailable_crew_ids.append(member.crew_id)
                        continue

                    has_other_active_assignment = TaskAssignment.objects.filter(
                        crew=member,
                        released_at__isnull=True,
                        task__status__in=ACTIVE_ASSIGNMENT_OPEN_TASK_STATUSES,
                    ).exists()
                    if (
                        not has_other_active_assignment
                        and member.status == CrewMember.Status.OCCUPIED
                    ):
                        member.status = CrewMember.Status.AVAILABLE
                        member.save(update_fields=["status"])
                        released_crew_ids.append(member.crew_id)

            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.STATUS_CHANGE,
                old_value=previous_status,
                new_value=Task.Status.FINISHED,
                reason=(
                    f"Task #{locked_task.task_id} marked Finished; "
                    f"released {len(released_assignment_ids)} assignment(s)"
                )[:300],
                user=actor,
                request=locked_task.request,
            )
    except (TaskFinishError, PermissionError):
        raise
    except DatabaseError as exc:
        logger.exception(
            "Failed to mark task Finished",
            extra={
                "actor_id": actor.user_id,
                "task_id": task.task_id,
            },
        )
        raise TaskFinishError("save_failed", TASK_FINISH_NOT_SAVED_MESSAGE) from exc

    notify_requester_task_finished(task=locked_task, actor=actor)

    logger.info(
        "Task marked Finished and assigned crew released",
        extra={
            "actor_id": actor.user_id,
            "task_id": locked_task.task_id,
            "released_assignment_ids": released_assignment_ids,
            "released_crew_ids": released_crew_ids,
            "retained_unavailable_crew_ids": retained_unavailable_crew_ids,
        },
    )
    return TaskFinishResult(
        task=locked_task,
        released_assignment_ids=released_assignment_ids,
        released_crew_ids=released_crew_ids,
        retained_unavailable_crew_ids=retained_unavailable_crew_ids,
    )


STARTABLE_OVERTIME_STATUSES: tuple[str, ...] = (
    Task.OvertimeStatus.NOT_NEEDED,
    Task.OvertimeStatus.APPROVED,
)
OVERTIME_NOT_APPROVED_MESSAGE = "Overtime not approved."
TASK_CANNOT_BE_STARTED_MESSAGE = "Only Pending tasks can be marked as started."
TASK_START_NOT_SAVED_MESSAGE = "Task start could not be saved. Try again."


class TaskStartError(Exception):
    """Domain or persistence error raised when marking a Pending task as started fails (FR-034, BR-015)."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


def mark_task_started(
    *,
    actor: UserAccount,
    task: Task,
) -> Task:
    """Atomically transition a Pending task to In Progress, record actualStart, enforce overtime approval guard, and log to AuditLogEntry (FR-034, BR-015, DR-046, DR-048, FR-042)."""
    unit = _require_active_unit_staff_for_request(actor, task.request)

    try:
        with transaction.atomic():
            locked_task = (
                Task.objects.select_for_update()
                .select_related("request")
                .filter(task_id=task.task_id)
                .first()
            )
            if locked_task is None:
                raise TaskStartError("task_not_found", "Task not found.")
            if locked_task.request.unit_id != unit.unit_id:
                raise PermissionError(
                    "Unit staff may only start tasks belonging to their own unit."
                )
            if locked_task.status != Task.Status.PENDING:
                raise TaskStartError(
                    "invalid_task_status",
                    TASK_CANNOT_BE_STARTED_MESSAGE,
                )
            if locked_task.overtime_status not in STARTABLE_OVERTIME_STATUSES:
                raise TaskStartError(
                    "overtime_not_approved",
                    OVERTIME_NOT_APPROVED_MESSAGE,
                )

            now = timezone.now()
            formatted_start = timezone.localtime(now).strftime("%Y-%m-%d %H:%M")
            locked_task.status = Task.Status.IN_PROGRESS
            locked_task.actual_start = now
            locked_task.save(update_fields=["status", "actual_start"])

            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.STATUS_CHANGE,
                old_value=Task.Status.PENDING,
                new_value=Task.Status.IN_PROGRESS,
                reason=f"Task #{locked_task.task_id} started at {formatted_start}"[:300],
                user=actor,
                request=locked_task.request,
            )
    except (TaskStartError, PermissionError):
        raise
    except DatabaseError as exc:
        logger.exception(
            "Failed to mark task as started",
            extra={
                "actor_id": actor.user_id,
                "task_id": task.task_id,
            },
        )
        raise TaskStartError("save_failed", TASK_START_NOT_SAVED_MESSAGE) from exc

    logger.info(
        "Task marked as In Progress",
        extra={
            "actor_id": actor.user_id,
            "task_id": locked_task.task_id,
            "actual_start": locked_task.actual_start.isoformat() if locked_task.actual_start else None,
        },
    )
    return locked_task


CALLER_DEPARTMENT_REQUIRED_MESSAGE = "Please enter the caller's department."
PHONE_REQUEST_NOT_SAVED_MESSAGE = "Phone emergency request could not be saved. Try again."


class PhoneRequestEncodingError(Exception):
    """Domain or persistence error raised when encoding a phone-in emergency request fails (UC-02, BR-012, TC-043)."""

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
        self.field_errors = field_errors or {}


def encode_phone_emergency_request(
    *,
    actor: UserAccount,
    caller_name: str,
    caller_department: str,
    job_type: str,
    work_category: str,
    details: str,
    room_number: str,
    office_id: int,
    building_id: int,
    other_category_text: str = "",
    requester_id: int | None = None,
) -> ServiceRequest:
    """Encode a phone-in emergency request with source=Phone, isEmergency=True, SR-YYYY-NNNNN ID, and SUBMITTED status (UC-02, BR-012, DR-026..DR-028, DR-065, DR-084, FR-017, FR-042)."""
    _ensure_unit_staff(actor)
    if (
        not actor.is_active
        or actor.account_status != UserAccount.AccountStatus.ACTIVE
    ):
        raise PermissionError("Only active Unit Secretary or Supervisor accounts may encode phone requests.")
    unit = get_assigned_unit(actor)
    if unit is None:
        raise PermissionError("Unit staff account must be assigned to a service unit.")

    field_errors: dict[str, str] = {}

    normalized_caller_name = caller_name.strip() if isinstance(caller_name, str) else ""
    if len(normalized_caller_name) > 100:
        field_errors["caller_name"] = "Caller name must be at most 100 characters."

    normalized_department = (
        caller_department.strip() if isinstance(caller_department, str) else ""
    )
    if not normalized_department:
        field_errors["caller_department"] = CALLER_DEPARTMENT_REQUIRED_MESSAGE
    elif len(normalized_department) > 100:
        field_errors["caller_department"] = "Caller department must be at most 100 characters."

    if job_type not in ServiceRequest.JobType.values:
        field_errors["job_type"] = "Please select a valid job type."

    if work_category not in ServiceRequest.WorkCategory.values:
        field_errors["work_category"] = "Please select a valid work category."

    normalized_other = (
        other_category_text.strip() if isinstance(other_category_text, str) else ""
    )
    if work_category == ServiceRequest.WorkCategory.OTHERS:
        if not normalized_other:
            field_errors["other_category_text"] = "Please specify the work category."
        elif len(normalized_other) > 100:
            field_errors["other_category_text"] = "Other category must be at most 100 characters."
    else:
        normalized_other = ""

    normalized_details = details.strip() if isinstance(details, str) else ""
    if len(normalized_details) < 10:
        field_errors["details"] = "Concern details must be at least 10 characters."
    elif len(normalized_details) > 1000:
        field_errors["details"] = "Concern details must be at most 1000 characters."

    normalized_room = room_number.strip() if isinstance(room_number, str) else ""
    if not normalized_room:
        field_errors["room_number"] = "Room number is required."
    elif len(normalized_room) > 20:
        field_errors["room_number"] = "Room number must be at most 20 characters."

    office = Office.objects.filter(office_id=office_id).first()
    if office is None:
        field_errors["office_id"] = "Please select a valid office."

    building = Building.objects.filter(building_id=building_id).first()
    if building is None:
        field_errors["building_id"] = "Please select a valid building."

    linked_requester: UserAccount = actor
    if requester_id is not None:
        candidate = UserAccount.objects.filter(
            user_id=requester_id,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        ).first()
        if candidate is None:
            field_errors["requester_id"] = "Selected requester account is not valid."
        else:
            linked_requester = candidate

    if field_errors:
        raise PhoneRequestEncodingError(
            "validation_error",
            next(iter(field_errors.values())),
            field_errors=field_errors,
        )

    assert office is not None and building is not None

    year = timezone.localdate().year
    last_error: Exception | None = None
    for _ in range(5):
        try:
            with transaction.atomic():
                request_number = generate_next_request_number(year)
                service_request = ServiceRequest.objects.create(
                    request_number=request_number,
                    job_type=job_type,
                    work_category=work_category,
                    other_category_text=normalized_other,
                    details=normalized_details,
                    room_number=normalized_room,
                    source=ServiceRequest.Source.PHONE,
                    is_emergency=True,
                    caller_name=normalized_caller_name,
                    caller_department=normalized_department,
                    status=ServiceRequest.Status.SUBMITTED,
                    requester=linked_requester,
                    office=office,
                    building=building,
                    unit=unit,
                )
                caller_label = (
                    f"{normalized_caller_name} ({normalized_department})"
                    if normalized_caller_name
                    else normalized_department
                )
                AuditLogEntry.objects.create(
                    action=AuditLogEntry.Action.STATUS_CHANGE,
                    old_value="Phone Emergency Intake",
                    new_value=ServiceRequest.Status.SUBMITTED,
                    reason=(
                        f"Encoded phone emergency request {request_number} "
                        f"for {caller_label}"
                    )[:300],
                    user=actor,
                    request=service_request,
                )
                return service_request
        except IntegrityError as exc:
            last_error = exc
            continue
        except DatabaseError as exc:
            logger.exception(
                "Failed to encode phone emergency request",
                extra={"actor_id": actor.user_id, "unit_id": unit.unit_id},
            )
            raise PhoneRequestEncodingError(
                "save_failed",
                PHONE_REQUEST_NOT_SAVED_MESSAGE,
            ) from exc

    logger.exception(
        "Failed to generate unique request number for phone emergency request",
        extra={"actor_id": actor.user_id, "unit_id": unit.unit_id},
        exc_info=last_error,
    )
    raise PhoneRequestEncodingError("save_failed", PHONE_REQUEST_NOT_SAVED_MESSAGE)


OVERRIDABLE_TASK_STATUSES: tuple[str, ...] = (
    Task.Status.PENDING,
    Task.Status.AWAITING_APPROVAL,
    Task.Status.IN_PROGRESS,
)
INVALID_PRIORITY_LEVEL_MESSAGE = "Priority level must be between 1 and 4."
TASK_PRIORITY_OVERRIDE_NOT_ALLOWED_MESSAGE = (
    "Only Pending, Awaiting Approval, or In Progress tasks can have their priority overridden."
)
TASK_PRIORITY_OVERRIDE_NOT_SAVED_MESSAGE = "Priority override could not be saved. Try again."


class TaskPriorityOverrideError(Exception):
    """Domain or persistence error raised when manually overriding a task's priority level fails (FR-044, BR-007, CR-040)."""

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
        self.field_errors = field_errors or {}


def override_task_priority(
    *,
    actor: UserAccount,
    task: Task,
    new_priority_level: int,
    reason: str = "",
) -> Task:
    """Atomically override a task's priority level (1..4) and write a PRIORITY_OVERRIDE AuditLogEntry (FR-044, BR-007, CR-040, FR-042)."""
    unit = _require_active_unit_staff_for_request(actor, task.request)

    if type(new_priority_level) is not int or new_priority_level < 1 or new_priority_level > 4:
        raise TaskPriorityOverrideError(
            "invalid_priority_level",
            INVALID_PRIORITY_LEVEL_MESSAGE,
            field_errors={"priority_level": INVALID_PRIORITY_LEVEL_MESSAGE},
        )

    normalized_reason = reason.strip() if isinstance(reason, str) else ""
    if len(normalized_reason) > 300:
        raise TaskPriorityOverrideError(
            "validation_error",
            "Reason must be at most 300 characters.",
            field_errors={"reason": "Reason must be at most 300 characters."},
        )

    try:
        with transaction.atomic():
            locked_task = (
                Task.objects.select_for_update()
                .select_related("request")
                .filter(task_id=task.task_id)
                .first()
            )
            if locked_task is None:
                raise TaskPriorityOverrideError("task_not_found", "Task not found.")
            if locked_task.request.unit_id != unit.unit_id:
                raise PermissionError(
                    "Unit staff may only override priority for tasks belonging to their own unit."
                )
            if locked_task.status not in OVERRIDABLE_TASK_STATUSES:
                raise TaskPriorityOverrideError(
                    "invalid_task_status",
                    TASK_PRIORITY_OVERRIDE_NOT_ALLOWED_MESSAGE,
                )

            old_level = locked_task.priority_level
            locked_task.priority_level = new_priority_level
            locked_task.save(update_fields=["priority_level"])

            audit_reason = (
                normalized_reason
                or f"Manual priority override from Priority {old_level} to Priority {new_priority_level}"
            )[:300]
            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.PRIORITY_OVERRIDE,
                old_value=f"Priority {old_level}",
                new_value=f"Priority {new_priority_level}",
                reason=audit_reason,
                user=actor,
                request=locked_task.request,
            )
    except (TaskPriorityOverrideError, PermissionError):
        raise
    except DatabaseError as exc:
        logger.exception(
            "Failed to override task priority level",
            extra={
                "actor_id": actor.user_id,
                "task_id": task.task_id,
                "new_priority_level": new_priority_level,
            },
        )
        raise TaskPriorityOverrideError(
            "save_failed",
            TASK_PRIORITY_OVERRIDE_NOT_SAVED_MESSAGE,
        ) from exc

    logger.info(
        "Task priority level overridden",
        extra={
            "actor_id": actor.user_id,
            "task_id": locked_task.task_id,
            "new_priority_level": locked_task.priority_level,
        },
    )
    return locked_task
