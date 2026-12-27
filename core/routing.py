"""Shared service request tracking ID generation (FR-059, DR-020)."""

from core.models import ServiceRequest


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
