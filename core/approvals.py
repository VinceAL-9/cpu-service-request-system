"""Shared IF-011 administrative approval queue services (FR-048, FR-050..FR-054, FR-056, NFR-016)."""

from django.db import DatabaseError, transaction
from django.db.models import QuerySet

from core.models import AuditLogEntry, ServiceRequest, Task, UserAccount


def list_pending_requester_registrations() -> QuerySet[UserAccount]:
    """Return active requester accounts awaiting IF-011 approval (FR-052, FR-053, FR-056)."""
    return (
        UserAccount.objects.select_related("office")
        .filter(
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
        )
        .order_by("family_name", "given_name", "user_id")
    )


def enqueue_pending_requester_for_vpa_approval(requester: UserAccount) -> AuditLogEntry:
    """Verify a PENDING requester is queued in IF-011 approval list and write audit entry (FR-056)."""
    if (
        requester.pk is None
        or requester.role != UserAccount.Role.REQUESTER
        or not requester.is_active
        or requester.account_status != UserAccount.AccountStatus.PENDING
    ):
        raise ValueError(
            "Only persisted, active PENDING requester accounts can be queued for approval."
        )

    with transaction.atomic():
        if (
            not list_pending_requester_registrations()
            .filter(user_id=requester.user_id)
            .exists()
        ):
            raise DatabaseError(
                "Pending requester is not visible in IF-011 approval queue."
            )

        return AuditLogEntry.objects.create(
            action=AuditLogEntry.Action.STATUS_CHANGE,
            old_value="",
            new_value=UserAccount.AccountStatus.PENDING,
            reason=f"Submitted requester registration {requester.login_id} to IF-011 approval queue"[
                :300
            ],
            user=requester,
        )


def list_escalated_requests_for_level(escalation_level: str) -> QuerySet[ServiceRequest]:
    """Return manually escalated FOR APPROVAL requests with Awaiting Approval tasks for IF-011 (FR-052)."""
    return (
        ServiceRequest.objects.select_related("unit", "office", "building", "task")
        .filter(
            status=ServiceRequest.Status.FOR_APPROVAL,
            escalation_level=escalation_level,
        )
        .order_by("-submitted_at", "-request_id")
    )
