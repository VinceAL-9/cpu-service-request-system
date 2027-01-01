"""Crew domain services communicating strictly through core models (SRS v3.1: FR-038..FR-040, FR-065..FR-066, NFR-002, NFR-019)."""

from dataclasses import dataclass
from datetime import date, datetime, time
import logging

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import DatabaseError, IntegrityError, transaction
from django.db.models import Case, CharField, Exists, F, OuterRef, Prefetch, ProtectedError, Q, QuerySet, Value, When
from django.utils import timezone

from core.models import CrewMember, NAME_VALIDATOR, PlumbingArea, Task, TaskAssignment, UserAccount
from core.templatetags.ui import format_manila_datetime

logger = logging.getLogger(__name__)

# FR-039: public display lists only work that is open on the current working day.
TASK_DISPLAY_STATUSES = (Task.Status.PENDING, Task.Status.IN_PROGRESS)

# FR-066 / DR-077: open task statuses whose unreleased assignments keep a crew member OCCUPIED.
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
    """Domain or persistence error raised during unit-scoped CrewMember CRUD (FR-038, BR-04)."""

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
    """Derive displayed crew status per FR-065, FR-066, and DR-103.

    - Manual ON LEAVE overrides are always preserved.
    - Crew members with an active (unreleased, open) task assignment are OCCUPIED.
    - Unassigned crew members default to AVAILABLE.
    """
    if stored_status == CrewMember.Status.ON_LEAVE:
        return CrewMember.Status.ON_LEAVE
    if has_active_assignment:
        return CrewMember.Status.OCCUPIED
    return CrewMember.Status.AVAILABLE


def _with_effective_status(queryset: QuerySet[CrewMember]) -> QuerySet[CrewMember]:
    """Annotate CrewMember rows with derived display_status using a single EXISTS subquery."""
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
                status=CrewMember.Status.ON_LEAVE,
                then=Value(CrewMember.Status.ON_LEAVE),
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
    limit: int | None = None,
    offset: int = 0,
) -> CrewPage:
    """Return a bounded, role-scoped page of CrewMember records with derived FR-066 availability."""
    resolved_limit, resolved_offset = _resolve_pagination(limit, offset)

    if status and status not in CrewMember.Status.values:
        raise ValueError(f"Invalid crew status: {status!r}")

    if user.role == UserAccount.Role.UNIT_STAFF:
        if user.unit_id is None:
            return CrewPage(items=(), total=0, limit=resolved_limit, offset=resolved_offset)
        queryset = CrewMember.objects.select_related("unit").filter(unit_id=user.unit_id)
    else:
        raise CrewAccessDeniedError("Actor role is not authorized to list crew members.")

    queryset = _with_effective_status(queryset)

    if status:
        queryset = queryset.filter(display_status=status)

    ordered = queryset.order_by("family_name", "given_name", "crew_id")
    total = ordered.count()
    items = tuple(ordered[resolved_offset : resolved_offset + resolved_limit])
    return CrewPage(
        items=items,
        total=total,
        limit=resolved_limit,
        offset=resolved_offset,
    )


def get_crew_member_for_actor(user: UserAccount, crew_id: int) -> CrewMember:
    """Fetch a single CrewMember enforcing unit-level ownership and FR-066 display status."""
    crew_member = (
        _with_effective_status(CrewMember.objects.select_related("unit"))
        .filter(crew_id=crew_id)
        .first()
    )
    if crew_member is None:
        raise CrewNotFoundError(f"Crew member {crew_id} does not exist.")

    if user.role == UserAccount.Role.UNIT_STAFF:
        if user.unit_id is not None and crew_member.unit_id == user.unit_id:
            return crew_member
        raise CrewAccessDeniedError("Unit staff may only access crew assigned to their own unit.")

    raise CrewAccessDeniedError("Actor role is not authorized to inspect crew members.")


def is_task_display_working_day(day: date) -> bool:
    """Return True for Monday to Friday in Asia/Manila (FR-039)."""
    return day.weekday() < 5


def list_task_display_payload(
    unit_id: int,
    *,
    today: date | None = None,
    status: str | None = None,
    crew_query: str | None = None,
    now: datetime | None = None,
) -> list[dict]:
    """Return the day's actively assigned open tasks for a unit (FR-039, FR-040, NFR-002, NFR-019)."""
    current_tz = timezone.get_current_timezone()
    reference_now = now or timezone.now()
    day = today or timezone.localtime(reference_now, current_tz).date()
    if not is_task_display_working_day(day):
        return []

    day_start = timezone.make_aware(datetime.combine(day, time.min), current_tz)
    day_end = timezone.make_aware(datetime.combine(day, time.max), current_tz)

    normalized_status = status.strip() if isinstance(status, str) else ""
    if normalized_status and normalized_status not in TASK_DISPLAY_STATUSES:
        return []
    status_filter = (normalized_status,) if normalized_status else TASK_DISPLAY_STATUSES

    normalized_crew = crew_query.strip() if isinstance(crew_query, str) else ""

    active_assignments = (
        TaskAssignment.objects.filter(released_at__isnull=True)
        .select_related("crew")
        .only("assignment_id", "task_id", "crew__given_name", "crew__family_name")
        .order_by("crew__family_name", "crew__given_name", "assignment_id")
    )
    assignment_exists = TaskAssignment.objects.filter(
        task=OuterRef("pk"),
        released_at__isnull=True,
    )
    if normalized_crew:
        for token in normalized_crew.split():
            assignment_exists = assignment_exists.filter(
                Q(crew__given_name__icontains=token)
                | Q(crew__family_name__icontains=token)
            )

    tasks = (
        Task.objects.select_related("request")
        .only(
            "task_id",
            "description",
            "priority_level",
            "priority_rank",
            "planned_start",
            "planned_end",
            "status",
            "request__request_number",
            "request__target_completion_at",
        )
        .filter(
            request__unit_id=unit_id,
            status__in=status_filter,
            planned_start__lte=day_end,
            planned_end__gte=day_start,
        )
        .filter(Exists(assignment_exists))
        .prefetch_related(
            Prefetch("assignments", queryset=active_assignments, to_attr="active_assignments")
        )
        .order_by(
            "-priority_rank",
            F("request__target_completion_at").asc(nulls_last=True),
            "planned_start",
            "task_id",
        )
    )
    return [
        {
            "task_id": task.task_id,
            "description": task.description,
            "request_number": task.request.request_number,
            "priority_level": task.priority_level,
            "priority_rank": task.priority_rank,
            "planned_start": timezone.localtime(task.planned_start, current_tz).isoformat(),
            "planned_end": timezone.localtime(task.planned_end, current_tz).isoformat(),
            "planned_start_display": format_manila_datetime(task.planned_start),
            "planned_end_display": format_manila_datetime(task.planned_end),
            "status": task.status,
            "is_overdue": task.planned_end < reference_now and task.status != Task.Status.FINISHED,
            "crew_names": sorted(
                (assignment.crew.full_name for assignment in task.active_assignments),
                key=str.casefold,
            ),
        }
        for task in tasks
    ]


def _require_unit_staff_with_unit(actor: UserAccount) -> int:
    """Enforce that only active Unit Secretary/Supervisor accounts with an assigned unit may manage crew."""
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
    given_name: str,
    family_name: str,
    maintenance_level: int,
    plumbing_area: str = PlumbingArea.NONE,
    status: str | None = None,
) -> tuple[str, str, int, str, str | None]:
    field_errors: dict[str, str] = {}

    norm_given = given_name.strip() if isinstance(given_name, str) else ""
    norm_family = family_name.strip() if isinstance(family_name, str) else ""
    if not norm_given:
        field_errors["given_name"] = "Given name is required."
    elif len(norm_given) > 50:
        field_errors["given_name"] = "Given name must be at most 50 characters."
    else:
        try:
            NAME_VALIDATOR(norm_given)
        except ValidationError as exc:
            field_errors["given_name"] = exc.messages[0]

    if not norm_family:
        field_errors["family_name"] = "Family name is required."
    elif len(norm_family) > 50:
        field_errors["family_name"] = "Family name must be at most 50 characters."
    else:
        try:
            NAME_VALIDATOR(norm_family)
        except ValidationError as exc:
            field_errors["family_name"] = exc.messages[0]

    if type(maintenance_level) is not int or maintenance_level < 1 or maintenance_level > 4:
        field_errors["maintenance_level"] = "Maintenance level must be between 1 and 4."

    resolved_area = plumbing_area or PlumbingArea.NONE
    if resolved_area not in PlumbingArea.values:
        field_errors["plumbing_area"] = "Please select a valid plumbing area."

    resolved_status: str | None = status if status else None
    if resolved_status is not None and resolved_status not in (
        CrewMember.Status.AVAILABLE,
        CrewMember.Status.ON_LEAVE,
    ):
        field_errors["status"] = "Status must be Available or On Leave."

    if field_errors:
        raise CrewManagementError(
            "validation_error",
            next(iter(field_errors.values())),
            field_errors=field_errors,
        )

    return norm_given, norm_family, maintenance_level, resolved_area, resolved_status


def create_crew_member(
    *,
    actor: UserAccount,
    given_name: str,
    family_name: str,
    maintenance_level: int,
    plumbing_area: str = PlumbingArea.NONE,
) -> CrewMember:
    """Create a CrewMember strictly scoped to the Unit staff's own unit (FR-038, BR-04)."""
    unit_id = _require_unit_staff_with_unit(actor)
    norm_given, norm_family, resolved_level, resolved_area, _ = _validate_crew_payload(
        given_name=given_name,
        family_name=family_name,
        maintenance_level=maintenance_level,
        plumbing_area=plumbing_area,
    )

    try:
        with transaction.atomic():
            member = CrewMember.objects.create(
                given_name=norm_given,
                family_name=norm_family,
                maintenance_level=resolved_level,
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
    given_name: str,
    family_name: str,
    maintenance_level: int,
    plumbing_area: str = PlumbingArea.NONE,
    status: str | None = None,
) -> CrewMember:
    """Edit a CrewMember exclusively within the actor's own unit (FR-038, FR-065)."""
    unit_id = _require_unit_staff_with_unit(actor)
    norm_given, norm_family, resolved_level, resolved_area, resolved_status = _validate_crew_payload(
        given_name=given_name,
        family_name=family_name,
        maintenance_level=maintenance_level,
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

            locked_crew.given_name = norm_given
            locked_crew.family_name = norm_family
            locked_crew.maintenance_level = resolved_level
            locked_crew.plumbing_area = resolved_area
            update_fields = ["given_name", "family_name", "maintenance_level", "plumbing_area"]
            if resolved_status is not None:
                if resolved_status == CrewMember.Status.ON_LEAVE:
                    locked_crew.status = CrewMember.Status.ON_LEAVE
                else:
                    has_open = TaskAssignment.objects.filter(
                        crew_id=locked_crew.crew_id,
                        released_at__isnull=True,
                        task__status__in=ACTIVE_ASSIGNMENT_TASK_STATUSES,
                    ).exists()
                    locked_crew.status = (
                        CrewMember.Status.OCCUPIED
                        if has_open
                        else CrewMember.Status.AVAILABLE
                    )
                update_fields.append("status")
            locked_crew.save(update_fields=update_fields)
    except (CrewNotFoundError, CrewAccessDeniedError, CrewManagementError):
        raise
    except (IntegrityError, DatabaseError) as exc:
        logger.exception("Failed to update crew member", extra={"actor_id": actor.user_id, "crew_id": crew_id})
        raise CrewManagementError("save_failed", "Crew member changes could not be saved. Try again.") from exc

    return locked_crew


def toggle_crew_status(
    *,
    actor: UserAccount,
    crew_id: int,
    target_status: str,
) -> CrewMember:
    """Toggle a unit crew member between Available and On Leave (FR-065, FR-066, DR-103)."""
    unit_id = _require_unit_staff_with_unit(actor)
    if target_status not in (CrewMember.Status.AVAILABLE, CrewMember.Status.ON_LEAVE):
        raise CrewManagementError("validation_error", "Status must be Available or On Leave.")

    with transaction.atomic():
        locked_crew = CrewMember.objects.select_for_update().filter(crew_id=crew_id).first()
        if locked_crew is None:
            raise CrewNotFoundError(f"Crew member {crew_id} does not exist.")
        if locked_crew.unit_id != unit_id:
            raise CrewAccessDeniedError("Unit staff may only update crew assigned to their own unit.")
        if target_status == CrewMember.Status.ON_LEAVE:
            locked_crew.status = CrewMember.Status.ON_LEAVE
        else:
            has_open = TaskAssignment.objects.filter(
                crew_id=locked_crew.crew_id,
                released_at__isnull=True,
                task__status__in=ACTIVE_ASSIGNMENT_TASK_STATUSES,
            ).exists()
            locked_crew.status = (
                CrewMember.Status.OCCUPIED
                if has_open
                else CrewMember.Status.AVAILABLE
            )
        locked_crew.save(update_fields=["status"])
    return get_crew_member_for_actor(actor, crew_id)


def remove_crew_member(
    *,
    actor: UserAccount,
    crew_id: int,
) -> str:
    """Remove a CrewMember exclusively within the actor's unit unless assigned to an open task (FR-038)."""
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
