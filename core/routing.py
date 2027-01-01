"""Shared service request tracking ID generation and Director triage queueing (FR-059, DR-020)."""

import logging

from django.db import DatabaseError
from django.db.models import QuerySet

from core.models import Notification, ServiceRequest, UserAccount

logger = logging.getLogger(__name__)


def generate_next_request_number(year: int) -> str:
    """Return the next 13-character SR-YYYY-NNNNN tracking identifier for year (FR-059, DR-020)."""
    prefix = f"SR-{year}-"
    latest = (
        ServiceRequest.objects.filter(request_number__startswith=prefix)
        .order_by("-request_number")
        .values_list("request_number", flat=True)
        .first()
    )
    if latest is None:
        next_seq = 1
    else:
        try:
            next_seq = int(latest.rsplit("-", 1)[-1]) + 1
        except ValueError:
            next_seq = 1

    if next_seq > 99999:
        raise ValueError(f"Service request sequence exhausted for year {year}.")
    return f"{prefix}{next_seq:05d}"


def list_director_triage_inbox() -> QuerySet[ServiceRequest]:
    """Return SUBMITTED requests awaiting Unit Director Phase 3 triage with operational fields only (FR-059, FR-076, NFR-016)."""
    return (
        ServiceRequest.objects.select_related("office", "building")
        .only(
            "request_id",
            "request_number",
            "details",
            "room_number",
            "job_type",
            "work_category",
            "other_category_text",
            "is_emergency",
            "status",
            "submitted_at",
            "office__office_id",
            "office__name",
            "building__building_id",
            "building__name",
        )
        .prefetch_related("photos")
        .filter(
            status=ServiceRequest.Status.SUBMITTED,
            unit__isnull=True,
        )
        .order_by("submitted_at", "request_id")
    )


def alert_admins_on_triage_queue_failure(service_request: ServiceRequest) -> int:
    """Alert active VPA and Unit Director accounts via Notification when triage queueing fails (FR-059)."""
    admins = list(
        UserAccount.objects.filter(
            role__in=(UserAccount.Role.VPA, UserAccount.Role.UNIT_DIRECTOR),
            is_active=True,
            account_status=UserAccount.AccountStatus.ACTIVE,
        )
    )
    if not admins:
        return 0

    msg = (
        f"Triage queue alert: {service_request.request_number} could not be indexed into "
        "the incoming triage queue and is held for administrative review."
    )[:200]
    created = 0
    for admin_user in admins:
        try:
            Notification.objects.create(
                message=msg,
                user=admin_user,
                request=service_request,
            )
            created += 1
        except DatabaseError:
            logger.exception(
                "Failed to persist triage queue failure alert notification",
                extra={"request_id": service_request.request_id, "admin_id": admin_user.user_id},
            )
    return created


def enqueue_request_for_director_triage(service_request: ServiceRequest) -> bool:
    """Verify a newly SUBMITTED request is visible in the Unit Director triage inbox, or hold and alert admins (FR-059)."""
    try:
        queued = (
            list_director_triage_inbox()
            .filter(request_id=service_request.request_id)
            .exists()
        )
        if not queued:
            raise DatabaseError(
                f"Service request {service_request.request_number} is missing from Director triage inbox."
            )
        return True
    except DatabaseError:
        logger.exception(
            "Failed to verify service request in Unit Director triage queue; holding and alerting VPA/Director",
            extra={
                "request_id": service_request.request_id,
                "request_number": service_request.request_number,
            },
        )
        alert_admins_on_triage_queue_failure(service_request)
        return False
