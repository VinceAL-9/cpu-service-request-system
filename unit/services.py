"""Unit-staff domain services communicating strictly through core models."""

import logging

from django.db import DatabaseError, transaction
from django.db.models import QuerySet

from core.approvals import forward_over_budget_task_to_vpa
from core.models import AuditLogEntry, Task, ServiceRequest, Unit, UserAccount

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


def get_assigned_unit(user: UserAccount) -> Unit | None:
    """Return the maintenance Unit assigned to a Unit staff member, or None."""
    if user.role != UserAccount.Role.UNIT_STAFF:
        raise PermissionError(
            "Only Unit Secretary or Supervisor accounts belong to a unit scope."
        )
    if user.unit_id is None:
        return None
    return user.unit


def list_unit_tasks(user: UserAccount) -> QuerySet[Task]:
    """Return a unit's tasks ordered by priority, then planned start (FR-037)."""
    unit = get_assigned_unit(user)
    if unit is None:
        return Task.objects.none()

    return (
        Task.objects.select_related(
            "request", "request__requester", "request__office", "request__building"
        )
        .filter(request__unit=unit)
        .order_by("-priority_level", "planned_start", "task_id")
    )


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
                .select_related("request", "request__unit")
                .get(task_id=task.task_id)
            )
            locked_request = locked_task.request
            if locked_request.unit_id != unit.unit_id:
                raise PermissionError(
                    "Unit staff may only manage requests routed to their own unit."
                )

            if locked_task.estimated_total_cost <= unit.budget_limit:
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
