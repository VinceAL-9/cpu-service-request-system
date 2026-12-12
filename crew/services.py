"""Crew domain services communicating strictly through core models and config settings."""

from dataclasses import dataclass
from datetime import date
import logging

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import DatabaseError, IntegrityError, transaction
from django.db.models import Case, CharField, Exists, OuterRef, Prefetch, ProtectedError, QuerySet, Value, When
from django.utils import timezone

from core.models import CrewMember, NAME_VALIDATOR, PlumbingArea, Task, TaskAssignment, UserAccount

logger = logging.getLogger(__name__)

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


class CrewManagementError(Exception):
    """Domain or persistence error raised during unit-scoped CrewMember CRUD (UC-11, BR-004, TC-038)."""

    def __init__(
        self,
        error_code: str,
        message: str,
        *,
        field_errors: dict[str, str] | None = None,
        open_tasks: tuple[Task, ...] = (),
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.field_errors = field_errors or {}
        self.open_tasks = open_tasks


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


def list_task_display_payload(
    unit_id: int,
    *,
    today: date | None = None,
    status: str | None = None,
    crew_query: str | None = None,
) -> list[dict]:
    """Return the day's actively assigned open tasks for a unit, display-safe and ordered (FR-039, FR-040, NFR-002).

    A task is listed only when it has at least one assignment that has not been released,
    today falls within its planned start and end dates (inclusive), and it is Pending or
    In Progress. Weekends return an empty list.
    """
    day = today or timezone.localdate()
    if not is_task_display_working_day(day):
        return []

    normalized_status = status.strip() if isinstance(status, str) else ""
    if normalized_status and normalized_status not in TASK_DISPLAY_STATUSES:
        return []
    status_filter = (normalized_status,) if normalized_status else TASK_DISPLAY_STATUSES

    normalized_crew = crew_query.strip() if isinstance(crew_query, str) else ""

    active_assignments = (
        TaskAssignment.objects.filter(released_at__isnull=True)
        .select_related("crew")
        .only("assignment_id", "task_id", "crew__full_name")
        .order_by("crew__full_name", "assignment_id")
    )
    assignment_exists = TaskAssignment.objects.filter(
        task=OuterRef("pk"),
        released_at__isnull=True,
    )
    if normalized_crew:
        assignment_exists = assignment_exists.filter(
            crew__full_name__icontains=normalized_crew
        )

    tasks = (
        Task.objects.select_related("request")
        .only(
            "task_id",
            "description",
            "priority_level",
            "planned_start",
            "planned_end",
            "urgency",
            "status",
            "request__request_number",
        )
        .filter(
            request__unit_id=unit_id,
            status__in=status_filter,
            planned_start__lte=day,
            planned_end__gte=day,
        )
        .filter(Exists(assignment_exists))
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


def _require_unit_staff_with_unit(actor: UserAccount) -> int:
    """Enforce that only active Unit Secretary/Supervisor accounts with an assigned unit may manage crew (BR-004, UC-11)."""
    if (
        actor.role != UserAccount.Role.UNIT_STAFF
        or not actor.is_active
        or actor.account_status != UserAccount.AccountStatus.ACTIVE
    ):
        raise CrewAccessDeniedError("Only active Unit Secretary or Supervisor accounts may manage crew.")
    if actor.unit_id is None:
        raise CrewAccessDeniedError("Unit staff account is not assigned to a service unit.")
    return actor.unit_id


def _validate_crew_payload(
    *,
    full_name: str,
    trade: str,
    maintenance_level: int,
    employment_type: str,
    plumbing_area: str = PlumbingArea.NONE,
    status: str | None = None,
) -> tuple[str, str, int, str, str, str | None]:
    field_errors: dict[str, str] = {}

    normalized_name = full_name.strip() if isinstance(full_name, str) else ""
    if not normalized_name:
        field_errors["full_name"] = "Full name is required."
    elif len(normalized_name) > 100:
        field_errors["full_name"] = "Full name must be at most 100 characters."
    else:
        try:
            NAME_VALIDATOR(normalized_name)
        except ValidationError as exc:
            field_errors["full_name"] = exc.messages[0]

    if trade not in CrewMember.Trade.values:
        field_errors["trade"] = "Please select a valid trade."

    if type(maintenance_level) is not int or maintenance_level < 1 or maintenance_level > 4:
        field_errors["maintenance_level"] = "Maintenance level must be between 1 and 4."

    if employment_type not in CrewMember.EmploymentType.values:
        field_errors["employment_type"] = "Please select a valid employment type."

    resolved_area = plumbing_area or PlumbingArea.NONE
    if trade == CrewMember.Trade.PLUMBING:
        if resolved_area not in (PlumbingArea.A, PlumbingArea.B):
            field_errors["plumbing_area"] = "Plumbing area (Area A or Area B) is required for plumbers."
    else:
        resolved_area = PlumbingArea.NONE

    resolved_status: str | None = status if status else None
    if resolved_status is not None and resolved_status not in (
        CrewMember.Status.AVAILABLE,
        CrewMember.Status.UNAVAILABLE,
    ):
        field_errors["status"] = "Status must be Available or Unavailable."

    if field_errors:
        raise CrewManagementError(
            "validation_error",
            next(iter(field_errors.values())),
            field_errors=field_errors,
        )

    return (
        normalized_name,
        trade,
        maintenance_level,
        employment_type,
        resolved_area,
        resolved_status,
    )


def create_crew_member(
    *,
    actor: UserAccount,
    full_name: str,
    trade: str,
    maintenance_level: int,
    employment_type: str,
    plumbing_area: str = PlumbingArea.NONE,
) -> CrewMember:
    """Create a CrewMember strictly scoped to the Unit Secretary/Supervisor's own unit (UC-11, BR-004, DR-014..DR-018, DR-058, DR-064)."""
    unit_id = _require_unit_staff_with_unit(actor)
    (
        normalized_name,
        resolved_trade,
        resolved_level,
        resolved_employment,
        resolved_area,
        _,
    ) = _validate_crew_payload(
        full_name=full_name,
        trade=trade,
        maintenance_level=maintenance_level,
        employment_type=employment_type,
        plumbing_area=plumbing_area,
    )

    try:
        with transaction.atomic():
            member = CrewMember.objects.create(
                full_name=normalized_name,
                trade=resolved_trade,
                maintenance_level=resolved_level,
                employment_type=resolved_employment,
                plumbing_area=resolved_area,
                status=CrewMember.Status.AVAILABLE,
                unit_id=unit_id,
            )
    except (IntegrityError, DatabaseError) as exc:
        logger.exception("Failed to create crew member", extra={"actor_id": actor.user_id, "unit_id": unit_id})
        raise CrewManagementError("save_failed", "Crew member could not be saved. Try again.") from exc

    return member


def update_crew_member(
    *,
    actor: UserAccount,
    crew_id: int,
    full_name: str,
    trade: str,
    maintenance_level: int,
    employment_type: str,
    plumbing_area: str = PlumbingArea.NONE,
    status: str | None = None,
) -> CrewMember:
    """Edit a CrewMember exclusively within the actor's own unit (UC-11, BR-004)."""
    unit_id = _require_unit_staff_with_unit(actor)
    (
        normalized_name,
        resolved_trade,
        resolved_level,
        resolved_employment,
        resolved_area,
        resolved_status,
    ) = _validate_crew_payload(
        full_name=full_name,
        trade=trade,
        maintenance_level=maintenance_level,
        employment_type=employment_type,
        plumbing_area=plumbing_area,
        status=status,
    )

    try:
        with transaction.atomic():
            locked_crew = CrewMember.objects.select_for_update().filter(crew_id=crew_id).first()
            if locked_crew is None:
                raise CrewNotFoundError(f"Crew member {crew_id} does not exist.")
            if locked_crew.unit_id != unit_id:
                raise CrewAccessDeniedError("Unit staff may only edit crew assigned to their own unit.")

            locked_crew.full_name = normalized_name
            locked_crew.trade = resolved_trade
            locked_crew.maintenance_level = resolved_level
            locked_crew.employment_type = resolved_employment
            locked_crew.plumbing_area = resolved_area
            update_fields = [
                "full_name",
                "trade",
                "maintenance_level",
                "employment_type",
                "plumbing_area",
            ]
            if resolved_status is not None:
                locked_crew.status = resolved_status
                update_fields.append("status")
            locked_crew.save(update_fields=update_fields)
    except (CrewNotFoundError, CrewAccessDeniedError, CrewManagementError):
        raise
    except (IntegrityError, DatabaseError) as exc:
        logger.exception("Failed to update crew member", extra={"actor_id": actor.user_id, "crew_id": crew_id})
        raise CrewManagementError("save_failed", "Crew member changes could not be saved. Try again.") from exc

    return locked_crew


def remove_crew_member(
    *,
    actor: UserAccount,
    crew_id: int,
) -> str:
    """Remove a CrewMember exclusively within the actor's unit unless assigned to an open task (UC-11, BR-004, TC-038)."""
    unit_id = _require_unit_staff_with_unit(actor)

    try:
        with transaction.atomic():
            locked_crew = CrewMember.objects.select_for_update().filter(crew_id=crew_id).first()
            if locked_crew is None:
                raise CrewNotFoundError(f"Crew member {crew_id} does not exist.")
            if locked_crew.unit_id != unit_id:
                raise CrewAccessDeniedError("Unit staff may only remove crew assigned to their own unit.")

            open_assignments = list(
                TaskAssignment.objects.select_related("task", "task__request")
                .filter(
                    crew=locked_crew,
                    released_at__isnull=True,
                    task__status__in=ACTIVE_ASSIGNMENT_TASK_STATUSES,
                )
                .order_by("task_id")
            )
            if open_assignments:
                open_tasks = tuple(item.task for item in open_assignments)
                task_labels = ", ".join(
                    f"Task #{item.task_id} ({item.task.request.request_number}: {item.task.description})"
                    for item in open_assignments
                )
                raise CrewManagementError(
                    "assigned_to_open_task",
                    f"Cannot remove {locked_crew.full_name}: currently assigned to open task {task_labels}.",
                    open_tasks=open_tasks,
                )

            removed_name = locked_crew.full_name
            locked_crew.delete()
    except (CrewNotFoundError, CrewAccessDeniedError, CrewManagementError):
        raise
    except ProtectedError as exc:
        raise CrewManagementError(
            "has_assignment_history",
            "Crew member cannot be removed because historical task assignments exist.",
        ) from exc
    except DatabaseError as exc:
        logger.exception("Failed to remove crew member", extra={"actor_id": actor.user_id, "crew_id": crew_id})
        raise CrewManagementError("save_failed", "Crew member could not be removed. Try again.") from exc

    return removed_name
