"""Requester domain services communicating strictly through core models."""

from core.models import Office, UserAccount


def get_requester_office(user: UserAccount) -> Office | None:
    """Return the university Office linked to a Requester account, or None."""
    if user.role != UserAccount.Role.REQUESTER:
        raise PermissionError("Only Requester accounts have a requester office scope.")
    if user.office_id is None:
        return None
    return user.office
