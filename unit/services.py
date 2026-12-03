"""Unit-staff domain services communicating strictly through core models."""

from django.db.models import QuerySet

from core.models import Task, Unit, UserAccount


def get_assigned_unit(user: UserAccount) -> Unit | None:
    """Return the maintenance Unit assigned to a Unit staff member, or None."""
    if user.role != UserAccount.Role.UNIT_STAFF:
        raise PermissionError("Only Unit Secretary or Supervisor accounts belong to a unit scope.")
    if user.unit_id is None:
        return None
    return user.unit


def list_unit_tasks(user: UserAccount) -> QuerySet[Task]:
    """Return a unit's tasks ordered by priority, then planned start (FR-037)."""
    unit = get_assigned_unit(user)
    if unit is None:
        return Task.objects.none()

    return (
        Task.objects.select_related("request", "request__requester", "request__office", "request__building")
        .filter(request__unit=unit)
        .order_by("-priority_level", "planned_start", "task_id")
    )
