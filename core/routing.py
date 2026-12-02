"""Shared service request tracking ID generation and job-type-to-unit routing (FR-017, DR-020, DR-068)."""

from collections.abc import Mapping, Sequence

from django.conf import settings
from django.db.models import Q, QuerySet

from core.models import Notification, ServiceRequest, Unit, UserAccount

DEFAULT_JOB_TYPE_UNIT_MAPPING: dict[str, tuple[str, ...]] = {
    ServiceRequest.JobType.CARPENTRY: ("Facilities Maintenance and Services", "FMS"),
    ServiceRequest.JobType.PLUMBING: ("Facilities Maintenance and Services", "FMS"),
    ServiceRequest.JobType.REPAINTING: ("Facilities Maintenance and Services", "FMS"),
    ServiceRequest.JobType.OFFICE_RENOVATION: ("Facilities Maintenance and Services", "FMS"),
}


def resolve_responsible_unit(job_type: str) -> Unit | None:
    """Resolve the registered Service Unit responsible for job_type, or None if unmapped (FR-017, DR-068)."""
    mapping: Mapping[str, Sequence[str]] = getattr(
        settings,
        "JOB_TYPE_UNIT_MAPPING",
        DEFAULT_JOB_TYPE_UNIT_MAPPING,
    )
    candidate_names = tuple(name.strip() for name in mapping.get(job_type, ()) if name and name.strip())
    if not candidate_names:
        return None

    name_query = Q()
    for candidate in candidate_names:
        name_query |= Q(name__iexact=candidate)

    return Unit.objects.filter(name_query).order_by("unit_id").first()


def generate_next_request_number(year: int) -> str:
    """Return the next 13-character SR-YYYY-NNNNN tracking identifier for year (FR-017, DR-020)."""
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


def alert_vpa_for_unrouted_request(service_request: ServiceRequest) -> list[Notification]:
    """Create VPA Notification alerts for a held request with an unmapped job type (FR-017)."""
    vpa_users = UserAccount.objects.filter(
        role=UserAccount.Role.VPA,
        is_active=True,
        account_status=UserAccount.AccountStatus.ACTIVE,
    ).order_by("user_id")

    alert_message = f"Held {service_request.request_number}: no unit handles {service_request.job_type}."[:200]
    notifications: list[Notification] = []
    for vpa_user in vpa_users:
        notifications.append(
            Notification.objects.create(
                message=alert_message,
                user=vpa_user,
                request=service_request,
            )
        )
    return notifications


def list_held_unrouted_requests() -> QuerySet[ServiceRequest]:
    """Return SUBMITTED service requests held awaiting VPA unit routing (FR-017)."""
    return (
        ServiceRequest.objects.select_related("office", "building")
        .filter(
            unit__isnull=True,
            status=ServiceRequest.Status.SUBMITTED,
        )
        .order_by("-submitted_at", "-request_id")
    )
