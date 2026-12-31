"""Unit-staff domain services communicating strictly through core models (IF-013, SRS v3.1)."""

from collections.abc import Iterable
from datetime import datetime
from decimal import Decimal
import logging
import math
from typing import TypedDict

from django.db import DatabaseError, IntegrityError, transaction
from django.db.models import Exists, F, OuterRef, QuerySet
from django.utils import timezone

from core.approvals import TaskPriorityOverrideError, override_open_task_priority
from core.models import (
    PRIORITY_RANK_MAP,
    AuditLogEntry,
    Building,
    CrewMember,
    EscalationLevel,
    Notification,
    Office,
    PriorityLevel,
    ServiceRequest,
    Task,
    TaskAssignment,
    Unit,
    UserAccount,
)
from core.notifications import notify_requester_task_finished
from core.routing import generate_next_request_number
from core.templatetags.ui import format_manila_datetime

logger = logging.getLogger(__name__)

TASK_NOT_SAVED_MESSAGE = "Task could not be saved. Try again."
NOT_SENT_TO_DIRECTOR_MESSAGE = "Not sent to Director. Try again"
TASK_NOT_APPROVED_TO_START_MESSAGE = "Task is not approved to start."
CREW_ON_LEAVE_MESSAGE = "Crew member is on leave."
CREW_ALREADY_ASSIGNED_MESSAGE = "Already assigned to this task."
INVALID_PLANNED_DATES_MESSAGE = "Planned end cannot be before planned start."
INVALID_FINISH_TIME_MESSAGE = "Finish date and time cannot be before the start date and time."

TASK_DESCRIPTION_MAX_LENGTH = 1000
DESCRIPTION_REQUIRED_MESSAGE = "Task description is required."
DESCRIPTION_TOO_LONG_MESSAGE = "Task description must be at most 1,000 characters."
DATE_CHANGE_REASON_MAX_LENGTH = 300
DATE_CHANGE_REASON_REQUIRED_MESSAGE = "Please enter a reason for changing the planned dates."
DATE_CHANGE_REASON_TOO_LONG_MESSAGE = "Reason must be at most 300 characters."
RELEASE_REASON_MAX_LENGTH = 300
RELEASE_REASON_REQUIRED_MESSAGE = "Please enter a release reason to reassign this crew member."
RELEASE_REASON_TOO_LONG_MESSAGE = "Release reason must be at most 300 characters."
ESCALATION_REASON_MAX_LENGTH = 500
ESCALATION_REASON_REQUIRED_MESSAGE = "Please enter a reason for escalating this task."
ESCALATION_REASON_TOO_LONG_MESSAGE = "Escalation reason must be at most 500 characters."


class TaskRecordingError(Exception):
    """Raised when converting a service request to a task fails (FR-063)."""

    def __init__(self, error_code: str, message: str, *, field_errors: dict[str, str] | None = None) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.field_errors: dict[str, str] = dict(field_errors or {})


class TaskEditError(Exception):
    """Raised when editing a Pending task in place fails (FR-086)."""

    def __init__(self, error_code: str, message: str, *, field_errors: dict[str, str] | None = None) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.field_errors: dict[str, str] = dict(field_errors or {})


class TaskEscalationError(Exception):
    """Raised when manually escalating a task to the Unit Director fails (FR-064)."""

    def __init__(self, error_code: str, message: str, *, task: Task | None = None, service_request: ServiceRequest | None = None) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.task = task
        self.service_request = service_request


class UnitServiceRequestNotFoundError(LookupError):
    """Raised when a Service Request is not visible to the Unit staff actor."""


class UnitServiceRequestAccessError(PermissionError):
    """Raised when Unit staff attempt to access another Unit's Service Request."""


class TaskRescheduleError(Exception):
    """Raised when rescheduling a task's planned date-times fails (FR-072)."""

    def __init__(self, error_code: str, message: str, *, field_errors: dict[str, str] | None = None) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.field_errors: dict[str, str] = dict(field_errors or {})


class UnitTaskNotFoundError(LookupError):
    """Raised when a Task does not exist."""


class UnitTaskAccessError(PermissionError):
    """Raised when Unit staff attempt to access another Unit's Task."""


class CrewAssignmentError(Exception):
    """Raised when assigning or pulling out a crew member fails (FR-030, FR-065, FR-084, FR-085)."""

    def __init__(self, error_code: str, message: str, *, field_errors: dict[str, str] | None = None) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.field_errors: dict[str, str] = dict(field_errors or {})


class TaskFinishError(Exception):
    """Raised when marking a task Finished fails (FR-071, FR-081)."""

    def __init__(self, error_code: str, message: str, *, field_errors: dict[str, str] | None = None) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.field_errors: dict[str, str] = dict(field_errors or {})


class TaskFinishResult(TypedDict):
    task: Task
    released_crew_count: int
    notification_delivered: bool


class TaskStartError(Exception):
    """Raised when marking a task In Progress fails (FR-070)."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


class TaskTrackingUpdateError(Exception):
    """Raised when updating or confirming Phase 4 execution tracking fields fails (FR-081)."""

    def __init__(self, error_code: str, message: str, *, field_errors: dict[str, str] | None = None) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.field_errors: dict[str, str] = dict(field_errors or {})


class PhoneRequestEncodingError(Exception):
    """Raised when encoding a phone-in emergency request fails (FR-043)."""

    def __init__(self, error_code: str, message: str, *, field_errors: dict[str, str] | None = None) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.field_errors: dict[str, str] = dict(field_errors or {})


class RequestGroup(TypedDict):
    status: str
    requests: list[ServiceRequest]
    items: list[ServiceRequest]


class TaskGroup(TypedDict):
    status: str
    tasks: list[Task]
    items: list[Task]


def _ensure_unit_staff(user: UserAccount) -> None:
    if user.role != UserAccount.Role.UNIT_STAFF:
        raise PermissionError("Only Unit Secretary or Supervisor accounts have a unit scope.")


def get_assigned_unit(user: UserAccount) -> Unit | None:
    """Return the Service Unit assigned to a Unit Secretary or Supervisor."""
    _ensure_unit_staff(user)
    if user.unit_id is None:
        return None
    return user.unit


def list_unit_service_requests(user: UserAccount) -> QuerySet[ServiceRequest]:
    """Return active service requests routed to user's unit (excludes DECLINED per FR-062, BR-32)."""
    _ensure_unit_staff(user)
    if user.unit_id is None:
        return ServiceRequest.objects.none()
    return (
        ServiceRequest.objects.select_related("office", "building", "unit", "task")
        .filter(
            unit_id=user.unit_id,
            unit__supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
        )
        .exclude(status=ServiceRequest.Status.DECLINED)
        .order_by("-submitted_at", "-request_id")
    )


def list_unit_incoming_requests(user: UserAccount, *, limit: int = 50) -> list[RequestGroup]:
    """Group incoming routed unit requests by status, excluding DECLINED (FR-062, BR-32)."""
    bounded = max(1, min(limit, 200))
    requests = list(list_unit_service_requests(user)[:bounded])
    order = (
        ServiceRequest.Status.ROUTED,
        ServiceRequest.Status.SUBMITTED,
        ServiceRequest.Status.FOR_APPROVAL,
        ServiceRequest.Status.PROCESSED,
    )
    buckets: dict[str, list[ServiceRequest]] = {status: [] for status in order}
    for req in requests:
        if req.status in buckets:
            buckets[req.status].append(req)
    return [
        {"status": status, "requests": buckets[status], "items": buckets[status]}
        for status in order
        if buckets[status]
    ]


def list_unit_tasks(user: UserAccount, *, limit: int = 50) -> QuerySet[Task]:
    """Return unit tasks sorted by layered SLA priority, excluding DISCARDED (FR-062, FR-073, BR-32)."""
    _ensure_unit_staff(user)
    if user.unit_id is None:
        return Task.objects.none()
    return (
        Task.objects.select_related("request", "request__office", "request__building")
        .filter(
            request__unit_id=user.unit_id,
            request__unit__supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
        )
        .exclude(status=Task.Status.DISCARDED)
        .order_by(
            "-priority_rank",
            F("request__target_completion_at").asc(nulls_last=True),
            "planned_start",
            "task_id",
        )[: max(1, min(limit, 200))]
    )


def _group_by_status(items: Iterable, order: tuple[str, ...]) -> list:
    buckets: dict[str, list] = {status: [] for status in order}
    for item in items:
        if item.status in buckets:
            buckets[item.status].append(item)
    return [{"status": status, "items": buckets[status]} for status in order if buckets[status]]


def group_unit_tasks(tasks: Iterable[Task]) -> list[TaskGroup]:
    """Group tasks by active v3.1 status order (excluding Discarded)."""
    order = (
        Task.Status.PENDING,
        Task.Status.AWAITING_APPROVAL,
        Task.Status.IN_PROGRESS,
        Task.Status.FINISHED,
        Task.Status.CONFIRMED,
    )
    buckets: dict[str, list[Task]] = {status: [] for status in order}
    for task in tasks:
        if task.status in buckets:
            buckets[task.status].append(task)
    return [
        {"status": status, "tasks": buckets[status], "items": buckets[status]}
        for status in order
        if buckets[status]
    ]


def get_unit_service_request(user: UserAccount, request_id: int) -> ServiceRequest:
    """Fetch a ServiceRequest scoped strictly to the actor's unit."""
    _ensure_unit_staff(user)
    service_request = (
        ServiceRequest.objects.select_related("office", "building", "unit", "requester")
        .filter(request_id=request_id)
        .first()
    )
    if service_request is None:
        raise UnitServiceRequestNotFoundError("Service request not found.")
    if user.unit_id is None or service_request.unit_id != user.unit_id:
        raise UnitServiceRequestAccessError("Access denied.")
    return service_request


def get_unit_task(user: UserAccount, task_id: int) -> Task:
    """Fetch a Task scoped strictly to the actor's unit."""
    _ensure_unit_staff(user)
    task = (
        Task.objects.select_related("request", "request__unit", "request__office", "request__building")
        .filter(task_id=task_id)
        .first()
    )
    if task is None:
        raise UnitTaskNotFoundError("Task not found.")
    if user.unit_id is None or task.request.unit_id != user.unit_id:
        raise UnitTaskAccessError("Access denied.")
    return task


def compute_duration_and_delay(
    *,
    actual_start: datetime | None,
    actual_finish: datetime | None,
    target_completion_at: datetime | None,
    now: datetime | None = None,
) -> tuple[Decimal | None, int | None]:
    """Compute actual_duration_days and delay_days (FR-081)."""
    duration_days: Decimal | None = None
    if actual_start is not None and actual_finish is not None and actual_finish >= actual_start:
        elapsed_days = (actual_finish - actual_start).total_seconds() / 86400.0
        duration_days = Decimal(f"{elapsed_days:.2f}")

    delay_days: int | None = None
    if target_completion_at is not None:
        end_ref = actual_finish or (now or timezone.now())
        delta_seconds = (end_ref - target_completion_at).total_seconds()
        delay_days = max(0, math.ceil(delta_seconds / 86400.0)) if delta_seconds > 0 else 0
    return duration_days, delay_days


def record_task_for_request(
    *,
    actor: UserAccount,
    service_request: ServiceRequest,
    description: str,
    priority_level: str,
    planned_start: datetime,
    planned_end: datetime,
) -> Task:
    """Convert a routed (or unit phone Submitted) ServiceRequest into a Pending Task (FR-063)."""
    _ensure_unit_staff(actor)
    if actor.unit_id is None or service_request.unit_id != actor.unit_id:
        raise UnitServiceRequestAccessError("Access denied.")

    field_errors: dict[str, str] = {}
    normalized_desc = (description or "").strip()
    if not normalized_desc:
        field_errors["description"] = DESCRIPTION_REQUIRED_MESSAGE
    elif len(normalized_desc) > TASK_DESCRIPTION_MAX_LENGTH:
        field_errors["description"] = DESCRIPTION_TOO_LONG_MESSAGE

    if priority_level not in PriorityLevel.values:
        field_errors["priority_level"] = "Please select a valid layered priority level."

    if planned_start is None or planned_end is None:
        field_errors["planned_end"] = INVALID_PLANNED_DATES_MESSAGE
    elif planned_end < planned_start:
        field_errors["planned_end"] = INVALID_PLANNED_DATES_MESSAGE

    if field_errors:
        raise TaskRecordingError("validation_error", next(iter(field_errors.values())), field_errors=field_errors)

    try:
        with transaction.atomic():
            locked_req = ServiceRequest.objects.select_for_update().filter(request_id=service_request.request_id).first()
            if locked_req is None:
                raise UnitServiceRequestNotFoundError("Service request not found.")
            if Task.objects.filter(request_id=locked_req.request_id).exists():
                raise TaskRecordingError("already_converted", "This request already has a task.")
            if locked_req.status not in (ServiceRequest.Status.ROUTED, ServiceRequest.Status.SUBMITTED):
                raise TaskRecordingError("invalid_state", "Only Routed or phone Submitted requests can be converted.")

            task = Task.objects.create(
                description=normalized_desc,
                priority_level=priority_level,
                priority_rank=PRIORITY_RANK_MAP[priority_level],
                planned_start=planned_start,
                planned_end=planned_end,
                status=Task.Status.PENDING,
                request=locked_req,
            )
            previous_req_status = locked_req.status
            locked_req.status = ServiceRequest.Status.PROCESSED
            locked_req.save(update_fields=["status"])
            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.STATUS_CHANGE,
                old_value=previous_req_status,
                new_value=f"{ServiceRequest.Status.PROCESSED} / Task #{task.task_id} ({Task.Status.PENDING})",
                reason=f"Converted {locked_req.request_number} to Pending task"[:300],
                user=actor,
                request=locked_req,
            )
    except (TaskRecordingError, UnitServiceRequestNotFoundError, UnitServiceRequestAccessError):
        raise
    except (IntegrityError, DatabaseError) as exc:
        logger.exception("Failed to convert service request to task", extra={"request_id": service_request.request_id})
        raise TaskRecordingError("save_failed", TASK_NOT_SAVED_MESSAGE) from exc

    return task


def edit_pending_task(
    *,
    actor: UserAccount,
    task: Task,
    description: str,
    priority_level: str,
    planned_start: datetime,
    planned_end: datetime,
) -> Task:
    """Update an existing Pending Task row in place (preserving strict 1:1 Task.request) with atomic Task edit audit log (FR-086, BR-36, FR-075)."""
    _ensure_unit_staff(actor)
    if actor.unit_id is None or task.request.unit_id != actor.unit_id:
        raise UnitTaskAccessError("Access denied.")

    field_errors: dict[str, str] = {}
    normalized_desc = (description or "").strip()
    if not normalized_desc:
        field_errors["description"] = DESCRIPTION_REQUIRED_MESSAGE
    elif len(normalized_desc) > TASK_DESCRIPTION_MAX_LENGTH:
        field_errors["description"] = DESCRIPTION_TOO_LONG_MESSAGE

    if priority_level not in PriorityLevel.values:
        field_errors["priority_level"] = "Please select a valid layered priority level."

    if planned_start is None or planned_end is None:
        field_errors["planned_end"] = INVALID_PLANNED_DATES_MESSAGE
    elif planned_end < planned_start:
        field_errors["planned_end"] = INVALID_PLANNED_DATES_MESSAGE

    if field_errors:
        raise TaskEditError(
            "validation_error",
            next(iter(field_errors.values())),
            field_errors=field_errors,
        )

    try:
        with transaction.atomic():
            locked_task = (
                Task.objects.select_for_update()
                .select_related("request")
                .get(task_id=task.task_id)
            )
            if locked_task.status != Task.Status.PENDING:
                raise TaskEditError(
                    "invalid_state",
                    "Only Pending tasks can be edited.",
                )

            old_summary = (
                f"prio={locked_task.priority_level}, "
                f"window={format_manila_datetime(locked_task.planned_start)} to "
                f"{format_manila_datetime(locked_task.planned_end)}, "
                f"desc={locked_task.description}"
            )
            new_summary = (
                f"prio={priority_level}, "
                f"window={format_manila_datetime(planned_start)} to "
                f"{format_manila_datetime(planned_end)}, "
                f"desc={normalized_desc}"
            )

            locked_task.description = normalized_desc
            locked_task.priority_level = priority_level
            locked_task.priority_rank = PRIORITY_RANK_MAP[priority_level]
            locked_task.planned_start = planned_start
            locked_task.planned_end = planned_end
            locked_task.save(
                update_fields=[
                    "description",
                    "priority_level",
                    "priority_rank",
                    "planned_start",
                    "planned_end",
                ]
            )

            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.TASK_EDIT,
                old_value=old_summary[:500],
                new_value=new_summary[:500],
                reason=f"Edited Pending Task #{locked_task.task_id}"[:300],
                user=actor,
                request=locked_task.request,
            )
    except (TaskEditError, UnitTaskAccessError):
        raise
    except DatabaseError as exc:
        logger.exception("Failed to edit Pending task", extra={"task_id": task.task_id})
        raise TaskEditError("save_failed", TASK_NOT_SAVED_MESSAGE) from exc

    return locked_task


def forward_escalation_to_directors(
    *,
    service_request: ServiceRequest,
    task: Task,
    actor: UserAccount,
    escalation_reason: str,
) -> int:
    """Create in-system Notification rows for all active Unit Director accounts (FR-064)."""
    directors = list(
        UserAccount.objects.filter(
            role=UserAccount.Role.UNIT_DIRECTOR,
            is_active=True,
            account_status=UserAccount.AccountStatus.ACTIVE,
        ).order_by("user_id")
    )
    clipped = (
        f"{service_request.request_number} (Task #{task.task_id}) escalated by "
        f"{actor.full_name}: {escalation_reason}"
    )[:200]
    with transaction.atomic():
        for director in directors:
            Notification.objects.create(
                message=clipped,
                user=director,
                request=service_request,
            )
    return len(directors)


def escalate_task_to_director(
    *,
    actor: UserAccount,
    task: Task,
    escalation_reason: str,
) -> Task:
    """Manually escalate a converted Pending task to the Unit Director with mandatory reason (FR-064, DR-111, DR-112)."""
    _ensure_unit_staff(actor)
    if actor.unit_id is None or task.request.unit_id != actor.unit_id:
        raise UnitTaskAccessError("Access denied.")

    normalized_reason = (escalation_reason or "").strip()
    if not normalized_reason:
        raise TaskEscalationError("reason_required", ESCALATION_REASON_REQUIRED_MESSAGE)
    if len(normalized_reason) > ESCALATION_REASON_MAX_LENGTH:
        raise TaskEscalationError("reason_too_long", ESCALATION_REASON_TOO_LONG_MESSAGE)

    try:
        with transaction.atomic():
            locked_task = (
                Task.objects.select_for_update()
                .select_related("request")
                .get(task_id=task.task_id)
            )
            if locked_task.status != Task.Status.PENDING:
                raise TaskEscalationError(
                    "invalid_state",
                    "Only Pending tasks can be escalated to the Unit Director.",
                )
            locked_req = (
                ServiceRequest.objects.select_for_update()
                .get(request_id=locked_task.request_id)
            )
            prev_task_status = locked_task.status
            prev_req_status = locked_req.status

            locked_task.status = Task.Status.AWAITING_APPROVAL
            locked_task.escalation_level = EscalationLevel.DIRECTOR
            locked_task.escalation_reason = normalized_reason
            locked_task.save(
                update_fields=["status", "escalation_level", "escalation_reason"]
            )

            locked_req.status = ServiceRequest.Status.FOR_APPROVAL
            locked_req.escalation_level = EscalationLevel.DIRECTOR
            locked_req.escalation_reason = normalized_reason
            locked_req.save(
                update_fields=["status", "escalation_level", "escalation_reason"]
            )

            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.MANUAL_ESCALATION,
                old_value=f"{prev_req_status} / Task #{locked_task.task_id} ({prev_task_status})"[:500],
                new_value=(
                    f"{ServiceRequest.Status.FOR_APPROVAL} / Task #{locked_task.task_id} "
                    f"({Task.Status.AWAITING_APPROVAL}, {EscalationLevel.DIRECTOR})"
                )[:500],
                reason=normalized_reason[:300],
                user=actor,
                request=locked_req,
            )
    except (TaskEscalationError, UnitTaskAccessError):
        raise
    except DatabaseError as exc:
        logger.exception("Failed to save manual task escalation", extra={"task_id": task.task_id})
        raise TaskEscalationError(
            "save_failed",
            "Escalation could not be saved. Try again.",
        ) from exc

    try:
        forward_escalation_to_directors(
            service_request=locked_req,
            task=locked_task,
            actor=actor,
            escalation_reason=normalized_reason,
        )
    except DatabaseError as exc:
        logger.exception(
            "Failed to forward escalated task notification to Unit Director",
            extra={"task_id": locked_task.task_id, "request_id": locked_req.request_id},
        )
        try:
            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.MANUAL_ESCALATION,
                old_value=Task.Status.AWAITING_APPROVAL,
                new_value="Forwarding to Director failed",
                reason=NOT_SENT_TO_DIRECTOR_MESSAGE,
                user=actor,
                request=locked_req,
            )
        except DatabaseError:
            logger.exception(
                "Secondary audit write failed after Director notification error",
                extra={"task_id": locked_task.task_id},
            )
        raise TaskEscalationError(
            "forward_failed",
            NOT_SENT_TO_DIRECTOR_MESSAGE,
            task=locked_task,
            service_request=locked_req,
        ) from exc

    return locked_task


def reschedule_task_dates(
    *,
    actor: UserAccount,
    task: Task,
    planned_start: datetime,
    planned_end: datetime,
    reason: str,
) -> Task:
    """Update a task's planned start/end date-times with mandatory reason and audit log (FR-072)."""
    _ensure_unit_staff(actor)
    if actor.unit_id is None or task.request.unit_id != actor.unit_id:
        raise UnitTaskAccessError("Access denied.")

    normalized_reason = (reason or "").strip()
    if not normalized_reason:
        raise TaskRescheduleError("reason_required", DATE_CHANGE_REASON_REQUIRED_MESSAGE, field_errors={"reason": DATE_CHANGE_REASON_REQUIRED_MESSAGE})
    if len(normalized_reason) > DATE_CHANGE_REASON_MAX_LENGTH:
        raise TaskRescheduleError("reason_too_long", DATE_CHANGE_REASON_TOO_LONG_MESSAGE, field_errors={"reason": DATE_CHANGE_REASON_TOO_LONG_MESSAGE})
    if planned_end < planned_start:
        raise TaskRescheduleError("invalid_dates", INVALID_PLANNED_DATES_MESSAGE, field_errors={"planned_end": INVALID_PLANNED_DATES_MESSAGE})

    try:
        with transaction.atomic():
            locked_task = Task.objects.select_for_update().select_related("request").get(task_id=task.task_id)
            if locked_task.status not in (Task.Status.PENDING, Task.Status.AWAITING_APPROVAL):
                raise TaskRescheduleError("invalid_state", "Only Pending or Awaiting Approval tasks can be rescheduled.")
            old_val = f"{format_manila_datetime(locked_task.planned_start)} to {format_manila_datetime(locked_task.planned_end)}"
            new_val = f"{format_manila_datetime(planned_start)} to {format_manila_datetime(planned_end)}"
            locked_task.planned_start = planned_start
            locked_task.planned_end = planned_end
            locked_task.save(update_fields=["planned_start", "planned_end"])
            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.DATE_CHANGE,
                old_value=old_val[:500],
                new_value=new_val[:500],
                reason=normalized_reason[:300],
                user=actor,
                request=locked_task.request,
            )
    except TaskRescheduleError:
        raise
    except DatabaseError as exc:
        logger.exception("Failed to reschedule task", extra={"task_id": task.task_id})
        raise TaskRescheduleError("save_failed", "Schedule update could not be saved. Try again.") from exc
    return locked_task


def list_available_unit_crew(user: UserAccount) -> QuerySet[CrewMember]:
    """Return Available crew members in the actor's unit (excludes On Leave and Occupied, FR-065)."""
    _ensure_unit_staff(user)
    if user.unit_id is None:
        return CrewMember.objects.none()
    active_assignment = Exists(
        TaskAssignment.objects.filter(
            crew_id=OuterRef("pk"),
            released_at__isnull=True,
            task__status__in=(Task.Status.PENDING, Task.Status.AWAITING_APPROVAL, Task.Status.IN_PROGRESS),
        )
    )
    return (
        CrewMember.objects.filter(unit_id=user.unit_id)
        .exclude(status=CrewMember.Status.ON_LEAVE)
        .annotate(has_active_assignment=active_assignment)
        .filter(has_active_assignment=False)
        .order_by("family_name", "given_name", "crew_id")
    )


def list_reassignable_unit_crew(user: UserAccount, task: Task) -> QuerySet[CrewMember]:
    """Return Occupied crew members on other tasks eligible for pull-out (FR-084, BR-35)."""
    _ensure_unit_staff(user)
    if user.unit_id is None:
        return CrewMember.objects.none()
    on_this_task = Exists(
        TaskAssignment.objects.filter(crew_id=OuterRef("pk"), task_id=task.task_id, released_at__isnull=True)
    )
    on_other_task = Exists(
        TaskAssignment.objects.filter(
            crew_id=OuterRef("pk"),
            released_at__isnull=True,
            task__status__in=(Task.Status.PENDING, Task.Status.AWAITING_APPROVAL, Task.Status.IN_PROGRESS),
        ).exclude(task_id=task.task_id)
    )
    return (
        CrewMember.objects.filter(unit_id=user.unit_id)
        .exclude(status=CrewMember.Status.ON_LEAVE)
        .annotate(on_this_task=on_this_task, on_other_task=on_other_task)
        .filter(on_this_task=False, on_other_task=True)
        .order_by("family_name", "given_name", "crew_id")
    )


def list_reassignable_assignments(user: UserAccount, task: Task) -> QuerySet[TaskAssignment]:
    """Return active open-task assignments on other unit tasks eligible for pull-out (FR-084, BR-35)."""
    _ensure_unit_staff(user)
    if user.unit_id is None:
        return TaskAssignment.objects.none()
    on_this_task = Exists(
        TaskAssignment.objects.filter(crew_id=OuterRef("crew_id"), task_id=task.task_id, released_at__isnull=True)
    )
    return (
        TaskAssignment.objects.select_related("crew", "task", "task__request")
        .filter(
            crew__unit_id=user.unit_id,
            released_at__isnull=True,
            task__status__in=(Task.Status.PENDING, Task.Status.AWAITING_APPROVAL, Task.Status.IN_PROGRESS),
        )
        .exclude(crew__status=CrewMember.Status.ON_LEAVE)
        .exclude(task_id=task.task_id)
        .annotate(on_this_task=on_this_task)
        .filter(on_this_task=False)
        .order_by("crew__family_name", "crew__given_name", "task__priority_rank", "assignment_id")
    )


def list_active_task_assignments(task: Task) -> QuerySet[TaskAssignment]:
    """Return unreleased assignments for a task."""
    return (
        TaskAssignment.objects.select_related("crew")
        .filter(task_id=task.task_id, released_at__isnull=True)
        .order_by("crew__family_name", "crew__given_name", "assignment_id")
    )


def assign_available_crew_to_task(
    *,
    actor: UserAccount,
    task: Task,
    crew_id: int,
    release_reason: str = "",
) -> TaskAssignment:
    """Assign an Available crew member OR pull out an Occupied crew member with reason (FR-030, FR-065, FR-084, FR-085)."""
    _ensure_unit_staff(actor)
    if actor.unit_id is None or task.request.unit_id != actor.unit_id:
        raise UnitTaskAccessError("Access denied.")

    normalized_reason = (release_reason or "").strip()
    if len(normalized_reason) > RELEASE_REASON_MAX_LENGTH:
        raise CrewAssignmentError("reason_too_long", RELEASE_REASON_TOO_LONG_MESSAGE, field_errors={"release_reason": RELEASE_REASON_TOO_LONG_MESSAGE})

    try:
        with transaction.atomic():
            locked_task = Task.objects.select_for_update().select_related("request").get(task_id=task.task_id)
            if locked_task.status not in (Task.Status.PENDING, Task.Status.IN_PROGRESS):
                raise CrewAssignmentError("invalid_state", "Crew can only be assigned to Pending or In Progress tasks.")

            crew = CrewMember.objects.select_for_update().filter(crew_id=crew_id, unit_id=actor.unit_id).first()
            if crew is None:
                raise CrewAssignmentError("not_found", "Crew member not found in your unit.")
            if crew.status == CrewMember.Status.ON_LEAVE:
                raise CrewAssignmentError("on_leave", CREW_ON_LEAVE_MESSAGE)

            already_on_same = TaskAssignment.objects.filter(
                task_id=locked_task.task_id,
                crew_id=crew.crew_id,
                released_at__isnull=True,
            ).exists()
            if already_on_same:
                raise CrewAssignmentError("already_assigned", CREW_ALREADY_ASSIGNED_MESSAGE)

            other_active = list(
                TaskAssignment.objects.select_for_update()
                .select_related("task", "task__request")
                .filter(
                    crew_id=crew.crew_id,
                    released_at__isnull=True,
                    task__status__in=(Task.Status.PENDING, Task.Status.AWAITING_APPROVAL, Task.Status.IN_PROGRESS),
                )
                .exclude(task_id=locked_task.task_id)
            )
            now = timezone.now()
            if other_active:
                if not normalized_reason:
                    raise CrewAssignmentError(
                        "release_reason_required",
                        RELEASE_REASON_REQUIRED_MESSAGE,
                        field_errors={"release_reason": RELEASE_REASON_REQUIRED_MESSAGE},
                    )
                for prev in other_active:
                    prev.released_at = now
                    prev.release_reason = normalized_reason
                    prev.save(update_fields=["released_at", "release_reason"])
                action_type = AuditLogEntry.Action.CREW_PULL_OUT
                old_val = f"{crew.full_name} on Task #{other_active[0].task_id} ({other_active[0].task.priority_level})"
            else:
                action_type = AuditLogEntry.Action.CREW_ASSIGNMENT
                old_val = crew.status

            assignment = TaskAssignment.objects.create(task=locked_task, crew=crew, assigned_at=now)
            crew.status = CrewMember.Status.OCCUPIED
            crew.save(update_fields=["status"])
            AuditLogEntry.objects.create(
                action=action_type,
                old_value=old_val[:500],
                new_value=f"Assigned {crew.full_name} to Task #{locked_task.task_id} ({locked_task.priority_level})"[:500],
                reason=normalized_reason[:300],
                user=actor,
                request=locked_task.request,
            )
    except (CrewAssignmentError, UnitTaskAccessError):
        raise
    except DatabaseError as exc:
        logger.exception("Failed to assign crew member", extra={"task_id": task.task_id, "crew_id": crew_id})
        raise CrewAssignmentError("save_failed", "Crew assignment could not be saved. Try again.") from exc
    return assignment


def mark_task_started(
    *,
    actor: UserAccount,
    task: Task,
    actual_start: datetime | None = None,
) -> Task:
    """Start a Pending task with actual_start in Asia/Manila (FR-070, CON-12)."""
    _ensure_unit_staff(actor)
    if actor.unit_id is None or task.request.unit_id != actor.unit_id:
        raise UnitTaskAccessError("Access denied.")

    try:
        with transaction.atomic():
            locked_task = Task.objects.select_for_update().select_related("request").get(task_id=task.task_id)
            if locked_task.status in (Task.Status.AWAITING_APPROVAL, Task.Status.DISCARDED):
                raise TaskStartError("not_approved", TASK_NOT_APPROVED_TO_START_MESSAGE)
            if locked_task.status != Task.Status.PENDING:
                raise TaskStartError("invalid_state", "Only Pending tasks can be started.")
            resolved_start = actual_start or timezone.now()
            previous_status = locked_task.status
            locked_task.status = Task.Status.IN_PROGRESS
            locked_task.actual_start = resolved_start
            locked_task.save(update_fields=["status", "actual_start"])
            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.STATUS_CHANGE,
                old_value=previous_status,
                new_value=f"{Task.Status.IN_PROGRESS} (started {format_manila_datetime(resolved_start)})"[:500],
                reason=f"Task #{locked_task.task_id} started by unit staff"[:300],
                user=actor,
                request=locked_task.request,
            )
    except TaskStartError:
        raise
    except DatabaseError as exc:
        logger.exception("Failed to start task", extra={"task_id": task.task_id})
        raise TaskStartError("save_failed", "Task start could not be saved. Try again.") from exc
    return locked_task


def mark_task_finished(
    *,
    actor: UserAccount,
    task: Task,
    actual_finish: datetime | None = None,
) -> TaskFinishResult:
    """Finish a task with actual_finish DateTime, release crew, compute metrics, and notify requester (FR-069, FR-071, FR-081, FR-019)."""
    _ensure_unit_staff(actor)
    if actor.unit_id is None or task.request.unit_id != actor.unit_id:
        raise UnitTaskAccessError("Access denied.")

    now = timezone.now()
    resolved_finish = actual_finish or now
    if resolved_finish > now:
        raise TaskFinishError("future_finish", "Finish date and time cannot be in the future.", field_errors={"actual_finish": "Finish date and time cannot be in the future."})

    released_count = 0
    try:
        with transaction.atomic():
            locked_task = Task.objects.select_for_update().select_related("request", "request__requester").get(task_id=task.task_id)
            if locked_task.status not in (Task.Status.IN_PROGRESS, Task.Status.PENDING):
                raise TaskFinishError("invalid_state", "Only Pending or In Progress tasks can be finished.")
            if locked_task.actual_start is not None and resolved_finish < locked_task.actual_start:
                raise TaskFinishError(
                    "invalid_finish_time",
                    INVALID_FINISH_TIME_MESSAGE,
                    field_errors={"actual_finish": INVALID_FINISH_TIME_MESSAGE},
                )

            duration_days, delay_days = compute_duration_and_delay(
                actual_start=locked_task.actual_start or resolved_finish,
                actual_finish=resolved_finish,
                target_completion_at=locked_task.request.target_completion_at,
                now=now,
            )
            previous_status = locked_task.status
            locked_task.status = Task.Status.FINISHED
            locked_task.actual_finish = resolved_finish
            locked_task.actual_duration_days = duration_days
            locked_task.delay_days = delay_days
            locked_task.save(update_fields=["status", "actual_finish", "actual_duration_days", "delay_days"])

            active_assignments = list(
                TaskAssignment.objects.select_for_update()
                .select_related("crew")
                .filter(task_id=locked_task.task_id, released_at__isnull=True)
            )
            for assignment in active_assignments:
                assignment.released_at = resolved_finish
                assignment.save(update_fields=["released_at"])
                crew = assignment.crew
                still_busy = TaskAssignment.objects.filter(
                    crew_id=crew.crew_id,
                    released_at__isnull=True,
                    task__status__in=(Task.Status.PENDING, Task.Status.AWAITING_APPROVAL, Task.Status.IN_PROGRESS),
                ).exists()
                if not still_busy and crew.status != CrewMember.Status.ON_LEAVE:
                    crew.status = CrewMember.Status.AVAILABLE
                    crew.save(update_fields=["status"])
                    released_count += 1

            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.STATUS_CHANGE,
                old_value=previous_status,
                new_value=f"{Task.Status.FINISHED} (finished {format_manila_datetime(resolved_finish)})"[:500],
                reason=f"Task #{locked_task.task_id} finished"[:300],
                user=actor,
                request=locked_task.request,
            )
    except TaskFinishError:
        raise
    except DatabaseError as exc:
        logger.exception("Failed to finish task", extra={"task_id": task.task_id})
        raise TaskFinishError("save_failed", "Task completion could not be saved. Try again.") from exc

    notif_result = notify_requester_task_finished(task=locked_task, actor=actor)
    return {
        "task": locked_task,
        "released_crew_count": released_count,
        "notification_delivered": notif_result.delivered,
    }


def update_task_phase4_tracking(
    *,
    actor: UserAccount,
    task: Task,
    actual_start: datetime | None,
    actual_finish: datetime | None,
    actual_duration_days: Decimal | None = None,
    delay_days: int | None = None,
    reason: str = "",
) -> Task:
    """Calculate and/or manually confirm Phase 4 actualStart, actualFinish, actualDurationDays, and delayDays (FR-081, FR-075)."""
    _ensure_unit_staff(actor)
    if actor.unit_id is None or task.request.unit_id != actor.unit_id:
        raise UnitTaskAccessError("Access denied.")

    normalized_reason = (reason or "").strip()
    if len(normalized_reason) > 300:
        raise TaskTrackingUpdateError(
            "reason_too_long",
            "Note must be at most 300 characters.",
            field_errors={"reason": "Note must be at most 300 characters."},
        )

    now = timezone.now()
    try:
        with transaction.atomic():
            locked_task = (
                Task.objects.select_for_update()
                .select_related("request")
                .get(task_id=task.task_id)
            )
            if locked_task.status == Task.Status.DISCARDED:
                raise TaskTrackingUpdateError(
                    "invalid_state",
                    "Discarded tasks cannot be updated.",
                )

            resolved_start = actual_start if actual_start is not None else locked_task.actual_start
            resolved_finish = actual_finish if actual_finish is not None else locked_task.actual_finish

            if resolved_start is not None and resolved_finish is not None and resolved_finish < resolved_start:
                raise TaskTrackingUpdateError(
                    "invalid_finish_time",
                    INVALID_FINISH_TIME_MESSAGE,
                    field_errors={"actual_finish": INVALID_FINISH_TIME_MESSAGE},
                )
            if resolved_finish is not None and resolved_finish > now:
                raise TaskTrackingUpdateError(
                    "future_finish",
                    "Finish date and time cannot be in the future.",
                    field_errors={"actual_finish": "Finish date and time cannot be in the future."},
                )

            auto_duration, auto_delay = compute_duration_and_delay(
                actual_start=resolved_start,
                actual_finish=resolved_finish,
                target_completion_at=locked_task.request.target_completion_at,
                now=now,
            )
            final_duration = actual_duration_days if actual_duration_days is not None else auto_duration
            final_delay = delay_days if delay_days is not None else auto_delay

            old_summary = (
                f"start={format_manila_datetime(locked_task.actual_start)}, "
                f"finish={format_manila_datetime(locked_task.actual_finish)}, "
                f"duration={locked_task.actual_duration_days}, delay={locked_task.delay_days}"
            )
            new_summary = (
                f"start={format_manila_datetime(resolved_start)}, "
                f"finish={format_manila_datetime(resolved_finish)}, "
                f"duration={final_duration}, delay={final_delay}"
            )

            locked_task.actual_start = resolved_start
            locked_task.actual_finish = resolved_finish
            locked_task.actual_duration_days = final_duration
            locked_task.delay_days = final_delay
            locked_task.save(
                update_fields=[
                    "actual_start",
                    "actual_finish",
                    "actual_duration_days",
                    "delay_days",
                ]
            )

            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.TASK_EDIT,
                old_value=old_summary[:500],
                new_value=new_summary[:500],
                reason=(normalized_reason or f"Phase 4 tracking confirmed for Task #{locked_task.task_id}")[:300],
                user=actor,
                request=locked_task.request,
            )
    except (TaskTrackingUpdateError, UnitTaskAccessError):
        raise
    except DatabaseError as exc:
        logger.exception("Failed to update Phase 4 task tracking", extra={"task_id": task.task_id})
        raise TaskTrackingUpdateError(
            "save_failed",
            "Phase 4 tracking could not be saved. Try again.",
        ) from exc

    return locked_task


def override_task_priority(
    *,
    actor: UserAccount,
    task: Task,
    priority_level: str,
    reason: str = "",
) -> Task:
    """Manually override an open task's layered SLA priority via shared core capability (FR-074, FR-075)."""
    try:
        return override_open_task_priority(
            actor=actor,
            task_id=task.task_id,
            priority_level=priority_level,
            reason=reason,
        )
    except PermissionError as exc:
        raise UnitTaskAccessError("Access denied.") from exc


def encode_phone_emergency_request(
    *,
    actor: UserAccount,
    caller_department: str,
    office: Office,
    building: Building,
    room_number: str,
    details: str,
    caller_name: str = "",
    job_type: str = "",
    work_category: str = "",
    other_category_text: str = "",
    requester: UserAccount | None = None,
) -> ServiceRequest:
    """Encode a phone-in emergency request directly under the actor's unit (FR-043)."""
    _ensure_unit_staff(actor)
    if actor.unit_id is None:
        raise PhoneRequestEncodingError("no_unit", "No unit is assigned to this account.")

    normalized_dept = (caller_department or "").strip()
    if not normalized_dept:
        raise PhoneRequestEncodingError(
            "caller_department_required",
            "Please enter the caller's department.",
            field_errors={"caller_department": "Please enter the caller's department."},
        )

    normalized_room = (room_number or "").strip()
    if not normalized_room or len(normalized_room) > 20:
        raise PhoneRequestEncodingError(
            "invalid_room",
            "Room number is required (up to 20 characters).",
            field_errors={"room_number": "Room number is required (up to 20 characters)."},
        )

    normalized_details = (details or "").strip()
    if len(normalized_details) < 10 or len(normalized_details) > 1000:
        raise PhoneRequestEncodingError(
            "invalid_details",
            "Concern details must be between 10 and 1,000 characters.",
            field_errors={"details": "Concern details must be between 10 and 1,000 characters."},
        )

    normalized_other = (other_category_text or "").strip()
    if work_category == ServiceRequest.WorkCategory.OTHERS and not normalized_other:
        raise PhoneRequestEncodingError(
            "other_category_required",
            "Please specify the work category.",
            field_errors={"other_category_text": "Please specify the work category."},
        )

    linked_requester = requester or actor
    now = timezone.now()
    try:
        with transaction.atomic():
            request_number = generate_next_request_number(now.year)
            service_request = ServiceRequest.objects.create(
                request_number=request_number,
                job_type=(job_type or "").strip(),
                work_category=(work_category or "").strip(),
                other_category_text=normalized_other if work_category == ServiceRequest.WorkCategory.OTHERS else "",
                details=normalized_details,
                room_number=normalized_room,
                source=ServiceRequest.Source.PHONE,
                is_emergency=True,
                caller_name=(caller_name or "").strip(),
                caller_department=normalized_dept,
                status=ServiceRequest.Status.SUBMITTED,
                submitted_at=now,
                requester=linked_requester,
                office=office,
                building=building,
                unit_id=actor.unit_id,
            )
            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.STATUS_CHANGE,
                old_value="",
                new_value=ServiceRequest.Status.SUBMITTED,
                reason=f"Phone emergency request encoded for {normalized_dept}"[:300],
                user=actor,
                request=service_request,
            )
    except (IntegrityError, DatabaseError) as exc:
        logger.exception("Failed to encode phone emergency request", extra={"actor_id": actor.user_id})
        raise PhoneRequestEncodingError("save_failed", "Emergency request could not be saved. Try again.") from exc
    return service_request
