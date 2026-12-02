"""Shared VPA approval queue services for pending requester registrations (FR-008, FR-009, FR-012)."""

from django.db import DatabaseError, transaction
from django.db.models import QuerySet

from core.models import AuditLogEntry, UserAccount


def list_pending_requester_registrations() -> QuerySet[UserAccount]:
    """Return active requester accounts awaiting VPA approval (FR-008, FR-009, FR-012)."""
    return (
        UserAccount.objects.select_related("office")
        .filter(
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
        )
        .order_by("user_id")
    )


def enqueue_pending_requester_for_vpa_approval(requester: UserAccount) -> AuditLogEntry:
    """Verify a PENDING requester is queued for VPA approval and record an audit entry (FR-012)."""
    if (
        requester.pk is None
        or requester.role != UserAccount.Role.REQUESTER
        or not requester.is_active
        or requester.account_status != UserAccount.AccountStatus.PENDING
    ):
        raise ValueError("Only persisted, active PENDING requester accounts can be queued for VPA approval.")

    with transaction.atomic():
        if not list_pending_requester_registrations().filter(user_id=requester.user_id).exists():
            raise DatabaseError("Pending requester is not visible in VPA approval queue.")

        return AuditLogEntry.objects.create(
            action=AuditLogEntry.Action.STATUS_CHANGE,
            old_value="",
            new_value=UserAccount.AccountStatus.PENDING,
            reason=f"Submitted requester registration {requester.login_id} to VPA approval list"[:300],
            user=requester,
        )
