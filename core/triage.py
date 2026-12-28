"""Phase 3 Director triage constants and Asia/Manila working-day SLA calculator (FR-076, DR-106..DR-110, BR-33, BR-37, NFR-019)."""

from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from django.utils import timezone

from core.models import PriorityLevel, ServiceRequest, Unit

MANILA_TZ = ZoneInfo("Asia/Manila")

# Exact 17 standardized SRS v3.1 Phase 3 categories (DR-092 / DR-106)
TRIAGE_CATEGORY_CHOICES: tuple[tuple[str, str], ...] = tuple(ServiceRequest.Category.choices)
TRIAGE_CATEGORY_VALUES: frozenset[str] = frozenset(ServiceRequest.Category.values)

# Phase 3 request classifications (DR-107)
REQUEST_TYPE_CHOICES: tuple[tuple[str, str], ...] = tuple(ServiceRequest.RequestType.choices)
REQUEST_TYPE_VALUES: frozenset[str] = frozenset(ServiceRequest.RequestType.values)

# Layered color-coded SLA priority tiers and working-day target ceilings (DR-097, BR-33, BR-37)
SLA_PRIORITY_CHOICES: tuple[tuple[str, str], ...] = (
    (PriorityLevel.RED, "Red (1–2 Working Days)"),
    (PriorityLevel.ORANGE, "Orange (3–5 Working Days)"),
    (PriorityLevel.YELLOW, "Yellow (6–10 Working Days)"),
    (PriorityLevel.BLUE, "Blue (Project)"),
)
SLA_PRIORITY_VALUES: frozenset[str] = frozenset(PriorityLevel.values)

SLA_WORKING_DAY_WINDOW: dict[str, int] = {
    PriorityLevel.RED: 2,
    PriorityLevel.ORANGE: 5,
    PriorityLevel.YELLOW: 10,
    PriorityLevel.BLUE: 30,
}


def to_manila(dt: datetime) -> datetime:
    """Convert any aware or naive datetime into Asia/Manila (UTC+08:00)."""
    if timezone.is_naive(dt):
        return dt.replace(tzinfo=MANILA_TZ)
    return dt.astimezone(MANILA_TZ)


def add_working_days(start_dt: datetime, working_days: int) -> datetime:
    """Advance start_dt by working_days weekdays (Mon–Fri) in Asia/Manila (UTC+08:00), skipping Sat/Sun (BR-33, NFR-019)."""
    if working_days < 0:
        raise ValueError("working_days must be non-negative.")

    current = to_manila(start_dt)
    if working_days == 0:
        return current

    remaining = working_days
    while remaining > 0:
        current = current + timedelta(days=1)
        if current.weekday() < 5:  # Monday=0 .. Friday=4
            remaining -= 1
    return current


def calculate_target_completion(
    submitted_at: datetime,
    priority_level: str,
    *,
    manual_target: datetime | None = None,
) -> datetime:
    """Compute target_completion_at in Asia/Manila (UTC+08:00) from submitted_at + layered SLA window (FR-076, DR-110, BR-33)."""
    if priority_level not in SLA_WORKING_DAY_WINDOW:
        raise ValueError(f"Unsupported layered SLA priority: {priority_level!r}")

    manila_submitted = to_manila(submitted_at)
    if manual_target is not None and priority_level == PriorityLevel.BLUE:
        manila_manual = to_manila(manual_target)
        if manila_manual < manila_submitted:
            raise ValueError("Target completion cannot be earlier than the submission timestamp.")
        return manila_manual

    return add_working_days(manila_submitted, SLA_WORKING_DAY_WINDOW[priority_level])


def unit_has_active_supervisor(unit: Unit | None) -> bool:
    """Return True when a Unit has an active, approved supervisor in the directory (FR-076, FR-077)."""
    if unit is None or unit.supervisor_id is None or unit.supervisor is None:
        return False
    sup = unit.supervisor
    return bool(sup.is_active and sup.account_status == sup.AccountStatus.ACTIVE)


def resolve_unit_in_charge_name(unit: Unit | None, other_unit_contact: str = "") -> str:
    """Resolve the point-of-contact (In Charge) name for a routed ServiceRequest (FR-076, FR-077)."""
    manual = (other_unit_contact or "").strip()
    if manual:
        return manual
    if unit_has_active_supervisor(unit):
        assert unit is not None and unit.supervisor is not None
        return unit.supervisor.full_name
    return ""
