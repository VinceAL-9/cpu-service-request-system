"""Shared VPA approval queue services for pending requester registrations (FR-008, FR-009, FR-012)."""

from django.db import DatabaseError, transaction
from django.db.models import QuerySet

from core.models import AuditLogEntry, Notification, ServiceRequest, Task, UserAccount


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
        raise ValueError(
            "Only persisted, active PENDING requester accounts can be queued for VPA approval."
        )

    with transaction.atomic():
        if (
            not list_pending_requester_registrations()
            .filter(user_id=requester.user_id)
            .exists()
        ):
            raise DatabaseError(
                "Pending requester is not visible in VPA approval queue."
            )

        return AuditLogEntry.objects.create(
            action=AuditLogEntry.Action.STATUS_CHANGE,
            old_value="",
            new_value=UserAccount.AccountStatus.PENDING,
            reason=f"Submitted requester registration {requester.login_id} to VPA approval list"[
                :300
            ],
            user=requester,
        )


def list_over_budget_requests_for_vpa() -> QuerySet[ServiceRequest]:
    """Return service requests and linked tasks awaiting VPA over-budget approval (FR-008, FR-026)"""
    return (
        ServiceRequest.objects.select_related("unit", "office", "building", "task")
        .filter(
            status=ServiceRequest.Status.FOR_VPA_APPROVAL,
            task__status=Task.Status.AWAITING_APPROVAL,
        )
        .order_by("-submitted_at", "-request_id")
    )


def forward_over_budget_task_to_vpa(
    *,
    service_request: ServiceRequest,
    task: Task,
) -> list[Notification]:
    """Verify an over-budget request-task is queued for VPA review and notify active VPA accounts (FR-026)."""
    if (
        service_request.pk is None
        or task.pk is None
        or task.request_id != service_request.request_id
        or service_request.status != ServiceRequest.Status.FOR_VPA_APPROVAL
        or task.status != Task.Status.AWAITING_APPROVAL
    ):
        raise ValueError(
            "Only persisted FOR VPA APPROVAL requests with an AWAITING APPROVAL task can be forwarded to the VPA."
        )

    vpa_users = UserAccount.objects.filter(
        role=UserAccount.Role.VPA,
        is_active=True,
        account_status=UserAccount.AccountStatus.ACTIVE,
    ).order_by("user_id")

    message = (
        f"{service_request.request_number} (Task #{task.task_id}) requires VPA approval: "
        f"PHP {task.estimated_total_cost:.2f} exceeds budget."
    )[:200]

    with transaction.atomic():
        if (
            not list_over_budget_requests_for_vpa()
            .filter(request_id=service_request.request_id)
            .exists()
        ):
            raise DatabaseError(
                "Over-budget request-task is not visible in the VPA approval queue."
            )

        notifications: list[Notification] = []
        for vpa_user in vpa_users:
            notifications.append(
                Notification.objects.create(
                    message=message, user=vpa_user, request=service_request
                )
            )
        return notifications
