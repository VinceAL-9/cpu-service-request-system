"""Crew domain services communicating strictly through core models and config settings."""

from dataclasses import dataclass

from django.conf import settings

from core.models import CrewMember, Task, UserAccount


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


def list_crew_for_actor(
    user: UserAccount,
    *,
    status: str | None = None,
    trade: str | None = None,
    limit: int | None = None,
    offset: int = 0,
) -> CrewPage:
    """Return a bounded, role-scoped page of CrewMember records for an authorized actor."""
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

    if status:
        queryset = queryset.filter(status=status)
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
    """Fetch a single CrewMember enforcing unit-level ownership for Unit staff."""
    crew_member = CrewMember.objects.select_related("unit").filter(crew_id=crew_id).first()
    if crew_member is None:
        raise CrewNotFoundError(f"Crew member {crew_id} does not exist.")

    if user.role == UserAccount.Role.VPA:
        return crew_member

    if user.role == UserAccount.Role.UNIT_STAFF:
        if user.unit_id is not None and crew_member.unit_id == user.unit_id:
            return crew_member
        raise CrewAccessDeniedError("Unit staff may only access crew assigned to their own unit.")

    raise CrewAccessDeniedError("Actor role is not authorized to inspect crew members.")


def list_task_display_payload(unit_id: int) -> list[dict[str, int | str]]:
    """Return display-safe task fields for a unit, deterministically ordered (FR-039)."""
    tasks = (
        Task.objects.select_related("request")
        .filter(request__unit_id=unit_id)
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
        }
        for task in tasks
    ]
