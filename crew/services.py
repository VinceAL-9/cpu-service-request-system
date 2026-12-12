"""Crew domain services communicating strictly through core models and config settings."""

from dataclasses import dataclass
from datetime import date

from django.conf import settings
from django.db.models import Case, CharField, Exists, OuterRef, Prefetch, QuerySet, Value, When
from django.utils import timezone

from core.models import CrewMember, Task, TaskAssignment, UserAccount

# FR-039: the public display lists only work that is open on the current working day.
TASK_DISPLAY_STATUSES = (Task.Status.PENDING, Task.Status.IN_PROGRESS)

# FR-029 / DR-077: open task statuses whose unreleased assignments keep a crew member OCCUPIED.
ACTIVE_ASSIGNMENT_TASK_STATUSES = (
    Task.Status.PENDING,
    Task.Status.AWAITING_APPROVAL,
    Task.Status.IN_PROGRESS,
)


class CrewAccessDeniedError(PermissionError):
    """Raised when an actor attempts to access crew records outside their authorized scope."""


class CrewNotFoundError(LookupError):
    """Raised when a requested CrewMember does not exist."""


@dataclass(frozen=True, slots=True)
class CrewPage:
    """Bounded, deterministic page of CrewMember records."""

    items: tuple[CrewMember, ...]
    total: int
    limit: int
    offset: int


def _resolve_pagination(limit: int | None, offset: int) -> tuple[int, int]:
    default_size = int(getattr(settings, "CREW_LIST_DEFAULT_PAGE_SIZE", 25))
    max_size = int(getattr(settings, "CREW_LIST_MAX_PAGE_SIZE", 100))

    resolved_limit = default_size if limit is None else limit
    if resolved_limit < 1 or resolved_limit > max_size:
        raise ValueError(f"limit must be between 1 and {max_size}.")
    if offset < 0:
        raise ValueError("offset must be non-negative.")
    return resolved_limit, offset


def resolve_crew_display_status(
    *,
    stored_status: str,
    has_active_assignment: bool,
) -> str:
    """Derive displayed crew status per FR-029 and DR-077.

    - Manual UNAVAILABLE overrides are always preserved (FR-028, FR-029).
    - Crew members with an active (unreleased, open) task assignment are OCCUPIED.
    - Unassigned crew members default to AVAILABLE.
    """
    if stored_status == CrewMember.Status.UNAVAILABLE:
        return CrewMember.Status.UNAVAILABLE
    if has_active_assignment:
        return CrewMember.Status.OCCUPIED
    return CrewMember.Status.AVAILABLE


def _with_effective_status(queryset: QuerySet[CrewMember]) -> QuerySet[CrewMember]:
    """Annotate CrewMember rows with derived display_status using a single EXISTS subquery (FR-029, DR-077)."""
    active_assignment = Exists(
        TaskAssignment.objects.filter(
            crew_id=OuterRef("pk"),
            released_at__isnull=True,
            task__status__in=ACTIVE_ASSIGNMENT_TASK_STATUSES,
        )
    )
    return queryset.annotate(
        has_active_assignment=active_assignment,
        display_status=Case(
            When(
                status=CrewMember.Status.UNAVAILABLE,
                then=Value(CrewMember.Status.UNAVAILABLE),
            ),
            When(
                has_active_assignment=True,
                then=Value(CrewMember.Status.OCCUPIED),
            ),
            default=Value(CrewMember.Status.AVAILABLE),
            output_field=CharField(),
        ),
    )


def list_crew_for_actor(
    user: UserAccount,
    *,
    status: str | None = None,
    trade: str | None = None,
    limit: int | None = None,
    offset: int = 0,
) -> CrewPage:
    """Return a bounded, role-scoped page of CrewMember records with derived FR-029 availability."""
    resolved_limit, resolved_offset = _resolve_pagination(limit, offset)

    if status and status not in CrewMember.Status.values:
        raise ValueError(f"Invalid crew status: {status!r}")
    if trade and trade not in CrewMember.Trade.values:
        raise ValueError(f"Invalid crew trade: {trade!r}")

    if user.role == UserAccount.Role.VPA:
        queryset = CrewMember.objects.select_related("unit").all()
    elif user.role == UserAccount.Role.UNIT_STAFF:
        if user.unit_id is None:
            return CrewPage(items=(), total=0, limit=resolved_limit, offset=resolved_offset)
        queryset = CrewMember.objects.select_related("unit").filter(unit_id=user.unit_id)
    else:
        raise CrewAccessDeniedError("Actor role is not authorized to list crew members.")

    queryset = _with_effective_status(queryset)

    if status:
        queryset = queryset.filter(display_status=status)
    if trade:
        queryset = queryset.filter(trade=trade)

    ordered = queryset.order_by("crew_id")
    total = ordered.count()
    items = tuple(ordered[resolved_offset : resolved_offset + resolved_limit])
    return CrewPage(
        items=items,
        total=total,
        limit=resolved_limit,
        offset=resolved_offset,
    )


def get_crew_member_for_actor(user: UserAccount, crew_id: int) -> CrewMember:
    """Fetch a single CrewMember enforcing unit-level ownership and FR-029 display status."""
    crew_member = (
        _with_effective_status(CrewMember.objects.select_related("unit"))
        .filter(crew_id=crew_id)
        .first()
    )
    if crew_member is None:
        raise CrewNotFoundError(f"Crew member {crew_id} does not exist.")

    if user.role == UserAccount.Role.VPA:
        return crew_member

    if user.role == UserAccount.Role.UNIT_STAFF:
        if user.unit_id is not None and crew_member.unit_id == user.unit_id:
            return crew_member
        raise CrewAccessDeniedError("Unit staff may only access crew assigned to their own unit.")

    raise CrewAccessDeniedError("Actor role is not authorized to inspect crew members.")


def is_task_display_working_day(day: date) -> bool:
    """Return True for Monday to Friday, the days the task display lists tasks (FR-039)."""
    return day.weekday() < 5


def list_task_display_payload(unit_id: int, *, today: date | None = None) -> list[dict]:
    """Return the day's actively assigned open tasks for a unit, display-safe and ordered (FR-039).

    A task is listed only when it has at least one assignment that has not been released,
    today falls within its planned start and end dates (inclusive), and it is Pending or
    In Progress. Weekends return an empty list.
    """
    day = today or timezone.localdate()
    if not is_task_display_working_day(day):
        return []

    active_assignments = (
        TaskAssignment.objects.filter(released_at__isnull=True)
        .select_related("crew")
        .order_by("crew__full_name", "assignment_id")
    )
    tasks = (
        Task.objects.select_related("request")
        .filter(
            request__unit_id=unit_id,
            status__in=TASK_DISPLAY_STATUSES,
            planned_start__lte=day,
            planned_end__gte=day,
        )
        .filter(
            Exists(
                TaskAssignment.objects.filter(task=OuterRef("pk"), released_at__isnull=True)
            )
        )
        .prefetch_related(
            Prefetch("assignments", queryset=active_assignments, to_attr="active_assignments")
        )
        .order_by("-priority_level", "planned_start", "task_id")
    )
    return [
        {
            "task_id": task.task_id,
            "description": task.description,
            "request_number": task.request.request_number,
            "priority_level": task.priority_level,
            "planned_start": task.planned_start.isoformat(),
            "planned_end": task.planned_end.isoformat(),
            "urgency": task.urgency,
            "status": task.status,
            "crew_names": sorted(
                (assignment.crew.full_name for assignment in task.active_assignments),
                key=str.casefold,
            ),
        }
        for task in tasks
    ]
