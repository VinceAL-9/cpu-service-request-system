"""Unit-staff domain services communicating strictly through core models."""

from collections.abc import Iterable
from typing import TypedDict

from django.db.models import QuerySet

from core.models import ServiceRequest, Task, Unit, UserAccount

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
    _ensure_unit_staff(user)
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


def list_unit_incoming_requests(user: UserAccount) -> list[RequestGroup]:
    """FR-023: the user's own unit's requests, grouped by status (empty groups left out).

    Scoped strictly to ``user.unit_id`` (DR-062, DR-068). A unit-less account gets an
    empty list rather than a ``unit IS NULL`` query, which would expose unrouted requests.
    """
    _ensure_unit_staff(user)
    if user.unit_id is None:
        return []

    requests = (
        ServiceRequest.objects.select_related("building")
        .filter(unit_id=user.unit_id)
        .order_by("submitted_at", "request_number")
    )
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
