"""Unit-staff domain services communicating strictly through core models."""

from core.models import Unit, UserAccount


def get_assigned_unit(user: UserAccount) -> Unit | None:
    """Return the maintenance Unit assigned to a Unit staff member, or None."""
    if user.role != UserAccount.Role.UNIT_STAFF:
        raise PermissionError("Only Unit Secretary or Supervisor accounts belong to a unit scope.")
    if user.unit_id is None:
        return None
    return user.unit
