"""VPA domain services: 20-character passcode login, cooldown enforcement, and unit registration (AS-09, DR-001 to DR-003, DR-078 to DR-081, FR-004)."""

from dataclasses import dataclass
from datetime import date, datetime, timedelta
from decimal import Decimal
import logging
import math
from typing import TypedDict

from django.conf import settings
from django.core.cache import cache
from django.db import DatabaseError, IntegrityError, transaction
from django.db.models import Count, F, QuerySet
from django.utils import timezone

from core.approvals import (
    list_over_budget_requests_for_vpa,
    list_overtime_tasks_for_vpa,
    list_pending_requester_registrations,
)
from core.auth import record_denied_access, verify_dummy_passcode, verify_passcode
from core.models import AuditLogEntry, Notification, ServiceRequest, Task, Task, Unit, UserAccount
from core.routing import list_held_unrouted_requests

logger = logging.getLogger(__name__)

VPA_PASSCODE_LENGTH: int = getattr(settings, "VPA_PASSCODE_LENGTH", 20)
VPA_COOLDOWN_SECONDS: int = getattr(settings, "VPA_COOLDOWN_SECONDS", 5)
VPA_COOLDOWN_CACHE_TTL: int = getattr(settings, "VPA_COOLDOWN_CACHE_TTL", 60)
_VPA_COOLDOWN_CACHE_PREFIX = "vpa_login_cooldown"

UNIT_NAME_MAX_LENGTH = 80
UNIT_BUDGET_MIN = Decimal("0.00")
UNIT_BUDGET_MAX = Decimal("10000000.00")
UNIT_BUDGET_DEFAULT = Decimal("100000.00")
UNIT_REQUEST_FORM_DETAILS_MAX_LENGTH = 2000

UNIT_ALREADY_EXISTS_MESSAGE = "Unit Already Exists"
INVALID_VALUES_MESSAGE = "Invalid Values"
APPROVAL_NOT_SAVED_MESSAGE = "Approval not saved. Try again."
REJECTION_REASON_MAX_LENGTH = 300
REJECTION_REASON_REQUIRED_MESSAGE = "Please enter a rejection reason."
REJECTION_REASON_TOO_LONG_MESSAGE = "Rejection reason must be at most 300 characters."
REJECTION_NOT_SAVED_MESSAGE = "Rejection not saved. Try again."
OVERTIME_DECISION_NOT_SAVED_MESSAGE = "Decision not saved. Try again."
DECISION_NOT_SAVED_MESSAGE = OVERTIME_DECISION_NOT_SAVED_MESSAGE
OVERTIME_NOT_SAVED_MESSAGE = OVERTIME_DECISION_NOT_SAVED_MESSAGE
DECLINE_REASON_MAX_LENGTH = 500
DECLINE_REASON_REQUIRED_MESSAGE = "Please enter a decline reason."
DECLINE_REASON_TOO_LONG_MESSAGE = "Decline reason must be at most 500 characters."
DECLINE_NOT_SAVED_MESSAGE = "Decline not saved. Try again."


class UnitRegistrationError(Exception):
    """Domain validation error raised when unit registration violates FR-004 / DR constraints."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


class RequesterApprovalError(Exception):
    """Domain or persistence error raised when approving a pending requester fails (FR-009)."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


class RequesterRejectionError(Exception):
    """Domain or persistence error raised when rejecting a pending requester fails (FR-010, DR-083)."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


class OvertimeDecisionError(Exception):
    """Domain or persistence error raised when saving a VPA overtime decision fails (FR-045)."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


class OverTimeDecisionError(OvertimeDecisionError):
    """Backward-compatible spelling for overtime decision handling."""


class OverBudgetDeclineError(Exception):
    """Domain or persistence error raised when declining an over-budget request-task fails (FR-003, DR-031)."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


class OverBudgetApprovalError(Exception):
    """Domain or persistence error raised when approving an over-budget request-task fails (FR-005)."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


@dataclass(frozen=True, slots=True)
class VPAAuthResult:
    """Outcome of a VPA 20-character passcode authentication attempt."""

    authenticated: bool
    user: UserAccount | None
    cooldown_remaining_seconds: int
    error_code: str
    message: str


def _get_passcode_length() -> int:
    return int(getattr(settings, "VPA_PASSCODE_LENGTH", VPA_PASSCODE_LENGTH))


def _get_cooldown_seconds() -> int:
    return int(getattr(settings, "VPA_COOLDOWN_SECONDS", VPA_COOLDOWN_SECONDS))


def _get_cooldown_cache_ttl() -> int:
    return int(getattr(settings, "VPA_COOLDOWN_CACHE_TTL", VPA_COOLDOWN_CACHE_TTL))


def _vpa_cooldown_cache_key(account_key: str) -> str:
    return f"{_VPA_COOLDOWN_CACHE_PREFIX}:{account_key}"


def get_vpa_cooldown_remaining(account_key: str) -> int:
    """Return whole seconds remaining in an active VPA login cooldown, or 0."""
    cache_key = _vpa_cooldown_cache_key(account_key)
    cooldown_until: datetime | None = cache.get(cache_key)
    if cooldown_until is None:
        return 0

    now = timezone.now()
    remaining_seconds = (cooldown_until - now).total_seconds()
    if remaining_seconds <= 0:
        cache.delete(cache_key)
        return 0
    return max(1, math.ceil(remaining_seconds))


def trigger_vpa_cooldown(account_key: str) -> int:
    """Start the configured login cooldown for the given VPA account key."""
    cooldown_seconds = _get_cooldown_seconds()
    cooldown_until = timezone.now() + timedelta(seconds=cooldown_seconds)
    cache.set(
        _vpa_cooldown_cache_key(account_key),
        cooldown_until,
        timeout=_get_cooldown_cache_ttl(),
    )
    return cooldown_seconds


def clear_vpa_cooldown(account_key: str) -> None:
    """Clear any stored VPA cooldown state for the given account key."""
    cache.delete(_vpa_cooldown_cache_key(account_key))


def authenticate_vpa_passcode(
    passcode: str,
    login_id: str | None = None,
    path: str = "/vpa/login/",
) -> VPAAuthResult:
    """Authenticate the VPA using a preset 20-character passcode with 5-second cooldown (AS-09, DR-081)."""
    passcode_length = _get_passcode_length()
    vpa_queryset = UserAccount.objects.select_related("unit", "office").filter(
        role=UserAccount.Role.VPA,
        is_active=True,
        account_status=UserAccount.AccountStatus.ACTIVE,
    )
    normalized_login_id = login_id.strip() if login_id else ""
    if normalized_login_id:
        vpa_queryset = vpa_queryset.filter(login_id=normalized_login_id)

    vpa_user = vpa_queryset.order_by("user_id").first()
    account_key = (
        str(vpa_user.user_id)
        if vpa_user is not None
        else (normalized_login_id or "vpa_default")
    )

    remaining = get_vpa_cooldown_remaining(account_key)
    if remaining > 0:
        logger.warning(
            "VPA login blocked by active cooldown",
            extra={
                "account_key": account_key,
                "cooldown_remaining_seconds": remaining,
                "path": path,
            },
        )
        return VPAAuthResult(
            authenticated=False,
            user=None,
            cooldown_remaining_seconds=remaining,
            error_code="cooldown_active",
            message=f"Too many attempts. Please wait {remaining} second(s) before trying again.",
        )

    if len(passcode) != passcode_length:
        verify_dummy_passcode(passcode or "invalid")
        cooldown_seconds = trigger_vpa_cooldown(account_key)
        if vpa_user is not None:
            record_denied_access(
                user=vpa_user,
                path=path,
                method="POST",
                reason=f"VPA login failed: passcode must be exactly {passcode_length} characters.",
            )
        return VPAAuthResult(
            authenticated=False,
            user=None,
            cooldown_remaining_seconds=cooldown_seconds,
            error_code="invalid_length",
            message=f"Invalid passcode. Please wait {cooldown_seconds} seconds before trying again.",
        )

    if vpa_user is None:
        verify_dummy_passcode(passcode)
        cooldown_seconds = trigger_vpa_cooldown(account_key)
        return VPAAuthResult(
            authenticated=False,
            user=None,
            cooldown_remaining_seconds=cooldown_seconds,
            error_code="invalid_passcode",
            message=f"Invalid passcode. Please wait {cooldown_seconds} seconds before trying again.",
        )

    if not verify_passcode(passcode, vpa_user.passcode_hash):
        cooldown_seconds = trigger_vpa_cooldown(account_key)
        record_denied_access(
            user=vpa_user,
            path=path,
            method="POST",
            reason="VPA login failed: passcode mismatch.",
        )
        return VPAAuthResult(
            authenticated=False,
            user=None,
            cooldown_remaining_seconds=cooldown_seconds,
            error_code="invalid_passcode",
            message=f"Invalid passcode. Please wait {cooldown_seconds} seconds before trying again.",
        )

    clear_vpa_cooldown(account_key)
    return VPAAuthResult(
        authenticated=True,
        user=vpa_user,
        cooldown_remaining_seconds=0,
        error_code="",
        message="",
    )


def get_eligible_unit_staff() -> QuerySet[UserAccount]:
    """Return active Unit Secretary/Supervisor accounts eligible for unit assignment (DR-078, DR-079)."""
    return UserAccount.objects.filter(
        role=UserAccount.Role.UNIT_STAFF,
        is_active=True,
        account_status=UserAccount.AccountStatus.ACTIVE,
    ).order_by("full_name", "user_id")


def list_registered_units() -> QuerySet[Unit]:
    """Return all registered service units with related supervisor and secretary loaded."""
    return Unit.objects.select_related("supervisor", "secretary").order_by("name", "unit_id")


VPA_REQUEST_STATUS_ORDER: tuple[str, ...] = (
    ServiceRequest.Status.SUBMITTED,
    ServiceRequest.Status.FOR_VPA_APPROVAL,
    ServiceRequest.Status.PROCESSED,
    ServiceRequest.Status.DECLINED,
)
VPA_TASK_STATUS_ORDER: tuple[str, ...] = (
    Task.Status.PENDING,
    Task.Status.AWAITING_APPROVAL,
    Task.Status.IN_PROGRESS,
    Task.Status.FINISHED,
    Task.Status.CONFIRMED,
    Task.Status.DISCARDED,
)


class UnitViewRequestRow(TypedDict):
    """Non-PII projection of a ServiceRequest for the VPA Unit View (FR-007, NFR-008)."""

    request_id: int
    request_number: str
    job_type: str
    work_category: str
    other_category_text: str
    details: str
    room_number: str
    source: str
    is_emergency: bool
    status: str
    submitted_at: datetime
    decline_reason: str
    office_name: str
    building_name: str
    task_priority_level: int | None
    task_status: str | None


class UnitViewTaskRow(TypedDict):
    """Non-PII projection of a Task for the VPA Unit View (FR-007, NFR-008)."""

    task_id: int
    request_number: str
    description: str
    urgency: str
    cost_class: str
    priority_level: int
    estimated_total_cost: Decimal
    materials: str
    planned_start: date
    planned_end: date
    actual_start: datetime | None
    actual_finish: date | None
    status: str
    overtime_status: str
    satisfaction_rating: str
    confirmed_at: date | None


class UnitRequestStatusGroup(TypedDict):
    status: str
    requests: list[UnitViewRequestRow]


class UnitTaskStatusGroup(TypedDict):
    status: str
    tasks: list[UnitViewTaskRow]


class StatusCountItem(TypedDict):
    status: str
    count: int


class UnitViewData(TypedDict):
    unit: Unit
    total_requests: int
    total_tasks: int
    request_status_counts: list[StatusCountItem]
    task_status_counts: list[StatusCountItem]
    request_groups: list[UnitRequestStatusGroup]
    task_groups: list[UnitTaskStatusGroup]


def get_vpa_unit_view_data(
    unit_id: int,
    *,
    limit: int | None = None,
    offset: int = 0,
) -> UnitViewData | None:
    """Fetch a unit's requests and tasks grouped by status and priority without requester or crew PII (FR-007, UC-07, NFR-001, NFR-008)."""
    unit = Unit.objects.select_related("supervisor", "secretary").filter(unit_id=unit_id).first()
    if unit is None:
        return None

    request_counts_map: dict[str, int] = {
        row["status"]: row["count"]
        for row in ServiceRequest.objects.filter(unit_id=unit.unit_id)
        .values("status")
        .annotate(count=Count("request_id"))
    }
    task_counts_map: dict[str, int] = {
        row["status"]: row["count"]
        for row in Task.objects.filter(request__unit_id=unit.unit_id)
        .values("status")
        .annotate(count=Count("task_id"))
    }

    # Strictly project non-PII columns: never select requester, caller_name, or crew assignments.
    request_qs = (
        ServiceRequest.objects.filter(unit_id=unit.unit_id)
        .values(
            "request_id",
            "request_number",
            "job_type",
            "work_category",
            "other_category_text",
            "details",
            "room_number",
            "source",
            "is_emergency",
            "status",
            "submitted_at",
            "decline_reason",
            "office__name",
            "building__name",
            "task__priority_level",
            "task__status",
        )
        .order_by(
            F("task__priority_level").desc(nulls_last=True),
            "-submitted_at",
            "-request_id",
        )
    )
    if limit is not None:
        request_qs = request_qs[offset : offset + limit]
    raw_requests = list(request_qs)

    requests_by_status: dict[str, list[UnitViewRequestRow]] = {
        status: [] for status in VPA_REQUEST_STATUS_ORDER
    }
    for row in raw_requests:
        projected_request: UnitViewRequestRow = {
            "request_id": row["request_id"],
            "request_number": row["request_number"],
            "job_type": row["job_type"],
            "work_category": row["work_category"],
            "other_category_text": row["other_category_text"],
            "details": row["details"],
            "room_number": row["room_number"],
            "source": row["source"],
            "is_emergency": row["is_emergency"],
            "status": row["status"],
            "submitted_at": row["submitted_at"],
            "decline_reason": row["decline_reason"],
            "office_name": row["office__name"],
            "building_name": row["building__name"],
            "task_priority_level": row["task__priority_level"],
            "task_status": row["task__status"],
        }
        requests_by_status.setdefault(row["status"], []).append(projected_request)

    task_qs = (
        Task.objects.filter(request__unit_id=unit.unit_id)
        .values(
            "task_id",
            "request__request_number",
            "description",
            "urgency",
            "cost_class",
            "priority_level",
            "estimated_total_cost",
            "materials",
            "planned_start",
            "planned_end",
            "actual_start",
            "actual_finish",
            "status",
            "overtime_status",
            "satisfaction_rating",
            "confirmed_at",
        )
        .order_by("-priority_level", "planned_start", "task_id")
    )
    if limit is not None:
        task_qs = task_qs[offset : offset + limit]
    raw_tasks = list(task_qs)

    tasks_by_status: dict[str, list[UnitViewTaskRow]] = {
        status: [] for status in VPA_TASK_STATUS_ORDER
    }
    for row in raw_tasks:
        projected_task: UnitViewTaskRow = {
            "task_id": row["task_id"],
            "request_number": row["request__request_number"],
            "description": row["description"],
            "urgency": row["urgency"],
            "cost_class": row["cost_class"],
            "priority_level": row["priority_level"],
            "estimated_total_cost": row["estimated_total_cost"],
            "materials": row["materials"],
            "planned_start": row["planned_start"],
            "planned_end": row["planned_end"],
            "actual_start": row["actual_start"],
            "actual_finish": row["actual_finish"],
            "status": row["status"],
            "overtime_status": row["overtime_status"],
            "satisfaction_rating": row["satisfaction_rating"],
            "confirmed_at": row["confirmed_at"],
        }
        tasks_by_status.setdefault(row["status"], []).append(projected_task)

    request_status_counts: list[StatusCountItem] = [
        {"status": status, "count": request_counts_map.get(status, 0)}
        for status in VPA_REQUEST_STATUS_ORDER
    ]
    task_status_counts: list[StatusCountItem] = [
        {"status": status, "count": task_counts_map.get(status, 0)}
        for status in VPA_TASK_STATUS_ORDER
    ]

    request_groups: list[UnitRequestStatusGroup] = [
        {"status": status, "requests": requests_by_status[status]}
        for status in VPA_REQUEST_STATUS_ORDER
        if requests_by_status[status]
    ]
    task_groups: list[UnitTaskStatusGroup] = [
        {"status": status, "tasks": tasks_by_status[status]}
        for status in VPA_TASK_STATUS_ORDER
        if tasks_by_status[status]
    ]

    return {
        "unit": unit,
        "total_requests": sum(request_counts_map.values()),
        "total_tasks": sum(task_counts_map.values()),
        "request_status_counts": request_status_counts,
        "task_status_counts": task_status_counts,
        "request_groups": request_groups,
        "task_groups": task_groups,
    }


def _is_eligible_unit_staff(account: UserAccount | None) -> bool:
    return (
        account is not None
        and account.role == UserAccount.Role.UNIT_STAFF
        and account.is_active
        and account.account_status == UserAccount.AccountStatus.ACTIVE
    )


def _has_valid_decimal_places(value: Decimal, max_places: int = 2) -> bool:
    exponent = value.as_tuple().exponent
    if not isinstance(exponent, int):
        return False
    return exponent >= -max_places


def register_unit(
    *,
    name: str,
    supervisor: UserAccount,
    secretary: UserAccount | None,
    budget_limit: Decimal,
    request_form_details: str,
) -> Unit:
    """Validate and persist a new Service Unit record (FR-004, DR-001 to DR-003, DR-078 to DR-080)."""
    normalized_name = name.strip()
    normalized_details = request_form_details.strip()

    if not normalized_name or len(normalized_name) > UNIT_NAME_MAX_LENGTH:
        raise UnitRegistrationError("invalid_values", INVALID_VALUES_MESSAGE)

    if not normalized_details or len(normalized_details) > UNIT_REQUEST_FORM_DETAILS_MAX_LENGTH:
        raise UnitRegistrationError("invalid_values", INVALID_VALUES_MESSAGE)

    if not _is_eligible_unit_staff(supervisor):
        raise UnitRegistrationError("invalid_values", INVALID_VALUES_MESSAGE)

    if secretary is not None and not _is_eligible_unit_staff(secretary):
        raise UnitRegistrationError("invalid_values", INVALID_VALUES_MESSAGE)

    if (
        not isinstance(budget_limit, Decimal)
        or not budget_limit.is_finite()
        or not _has_valid_decimal_places(budget_limit, max_places=2)
        or budget_limit < UNIT_BUDGET_MIN
        or budget_limit > UNIT_BUDGET_MAX
    ):
        raise UnitRegistrationError("invalid_values", INVALID_VALUES_MESSAGE)

    quantized_budget = budget_limit.quantize(Decimal("0.01"))

    if Unit.objects.filter(name__iexact=normalized_name).exists():
        raise UnitRegistrationError("duplicate_unit", UNIT_ALREADY_EXISTS_MESSAGE)

    try:
        with transaction.atomic():
            unit = Unit.objects.create(
                name=normalized_name,
                supervisor=supervisor,
                secretary=secretary,
                budget_limit=quantized_budget,
                request_form_details=normalized_details,
            )
            if supervisor.unit_id is None:
                supervisor.unit = unit
                supervisor.save(update_fields=["unit"])
            if secretary is not None and secretary.unit_id is None:
                secretary.unit = unit
                secretary.save(update_fields=["unit"])
    except IntegrityError as exc:
        raise UnitRegistrationError("duplicate_unit", UNIT_ALREADY_EXISTS_MESSAGE) from exc

    logger.info(
        "Service unit registered",
        extra={
            "unit_id": unit.unit_id,
            "unit_name": unit.name,
            "supervisor_id": supervisor.user_id,
            "secretary_id": secretary.user_id if secretary is not None else None,
        },
    )
    return unit


def list_pending_requesters() -> QuerySet[UserAccount]:
    """Return active requester accounts awaiting VPA approval (FR-009, FR-012, DR-013)."""
    return list_pending_requester_registrations()


def list_held_requests() -> QuerySet[ServiceRequest]:
    """Return SUBMITTED service requests held awaiting VPA unit routing (FR-017)."""
    return list_held_unrouted_requests()


def list_overtime_tasks_for_vpa() -> QuerySet[Task]:
    """Return tasks with overtime awaiting a VPA decision (FR-045)."""
    return (
        Task.objects.select_related(
            "request",
            "request__unit",
            "request__unit__secretary",
        )
        .filter(overtime_status=Task.OvertimeStatus.AWAITING_VPA)
        .order_by("-priority_level", "planned_start", "task_id")
    )


list_overtime_requests_for_vpa = list_overtime_tasks_for_vpa
list_tasks_awaiting_overtime_vpa = list_overtime_tasks_for_vpa


def handle_overtime_decision(
    *,
    vpa_user: UserAccount,
    task_id: int,
    decision: str,
) -> Task:
    """Atomically approve or decline task overtime and notify the Unit Secretary (FR-045, FR-042)."""
    normalized_decision = decision.strip().lower() if isinstance(decision, str) else ""
    decision_status = {
        "approve": Task.OvertimeStatus.APPROVED,
        "approved": Task.OvertimeStatus.APPROVED,
        "decline": Task.OvertimeStatus.DECLINED,
        "declined": Task.OvertimeStatus.DECLINED,
    }.get(normalized_decision)

    if decision_status is None:
        raise OvertimeDecisionError("invalid_decision", "Please select Approve or Decline.")
    if (
        vpa_user.role != UserAccount.Role.VPA
        or not vpa_user.is_active
        or vpa_user.account_status != UserAccount.AccountStatus.ACTIVE
    ):
        raise OvertimeDecisionError("invalid_actor", "Only an active VPA may decide overtime.")

    try:
        with transaction.atomic():
            task = (
                Task.objects.select_for_update()
                .select_related("request", "request__unit", "request__unit__secretary")
                .filter(task_id=task_id)
                .first()
            )
            if task is None:
                raise OvertimeDecisionError("not_found", "Overtime task not found.")
            if task.overtime_status != Task.OvertimeStatus.AWAITING_VPA:
                raise OvertimeDecisionError(
                    "invalid_state",
                    "Task overtime is not awaiting VPA approval.",
                )

            previous_status = task.overtime_status
            task.overtime_status = decision_status
            task.save(update_fields=["overtime_status"])

            reason = (
                f"VPA {'approved' if decision_status == Task.OvertimeStatus.APPROVED else 'declined'} "
                f"overtime for Task #{task.task_id}"
            )[:300]
            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.VPA_DECISION,
                old_value=previous_status,
                new_value=decision_status,
                reason=reason,
                user=vpa_user,
                request=task.request,
            )

            secretary = task.request.unit.secretary if task.request.unit_id is not None else None
            if (
                secretary is not None
                and secretary.role == UserAccount.Role.UNIT_STAFF
                and secretary.is_active
                and secretary.account_status == UserAccount.AccountStatus.ACTIVE
            ):
                Notification.objects.create(
                    message=(
                        f"{task.request.request_number}: overtime "
                        f"{'approved' if decision_status == Task.OvertimeStatus.APPROVED else 'declined'} "
                        f"by the VPA for Task #{task.task_id}"
                    )[:200],
                    user=secretary,
                    request=task.request,
                )
    except OvertimeDecisionError:
        raise
    except DatabaseError as exc:
        logger.exception(
            "Failed to save VPA overtime decision",
            extra={"vpa_user_id": vpa_user.user_id, "task_id": task_id},
        )
        raise OvertimeDecisionError(
            "save_failed",
            OVERTIME_DECISION_NOT_SAVED_MESSAGE,
        ) from exc

    logger.info(
        "VPA overtime decision saved",
        extra={
            "vpa_user_id": vpa_user.user_id,
            "task_id": task.task_id,
            "overtime_status": task.overtime_status,
        },
    )
    return task


# Short aliases for callers and tests that use a more direct service name.
decide_overtime_task = handle_overtime_decision
process_overtime_decision = handle_overtime_decision
decide_overtime_request = handle_overtime_decision
save_overtime_decision = handle_overtime_decision


def list_over_budget_approvals() -> QuerySet[ServiceRequest]:
    """Return service requests with FOR VPA APPROVAL status for the Approvals Screen (FR-008)."""
    return list_over_budget_requests_for_vpa()


def list_overtime_approvals() -> QuerySet[Task]:
    """Return weekend tasks awaiting VPA overtime approval for the Approvals Screen (FR-006, FR-008)."""
    return list_overtime_tasks_for_vpa()


def _format_over_budget_decline_notification(
    *,
    request_number: str,
    task_id: int,
    decline_reason: str,
) -> str:
    """Format an over-budget decline notification within the 200-character DR-056 limit."""
    prefix = f"{request_number} (Task #{task_id}) Declined (Task Discarded) by VPA: "
    max_reason_len = 200 - len(prefix)
    if len(decline_reason) <= max_reason_len:
        return f"{prefix}{decline_reason}"
    return f"{prefix}{decline_reason[: max_reason_len - 3]}..."


def decline_over_budget_request(
    *,
    vpa_user: UserAccount,
    request_id: int,
    decline_reason: str,
) -> tuple[ServiceRequest, Task]:
    """Atomically decline a forwarded over-budget request-task, audit, and notify Unit staff (FR-003, FR-042, IF-010)."""
    if (
        vpa_user.role != UserAccount.Role.VPA
        or not vpa_user.is_active
        or vpa_user.account_status != UserAccount.AccountStatus.ACTIVE
    ):
        raise OverBudgetDeclineError(
            "invalid_actor",
            "Only an active VPA may decline an over-budget request.",
        )

    normalized_reason = decline_reason.strip() if isinstance(decline_reason, str) else ""
    if not normalized_reason:
        raise OverBudgetDeclineError("reason_required", DECLINE_REASON_REQUIRED_MESSAGE)
    if len(normalized_reason) > DECLINE_REASON_MAX_LENGTH:
        raise OverBudgetDeclineError("reason_too_long", DECLINE_REASON_TOO_LONG_MESSAGE)

    try:
        with transaction.atomic():
            # Lock ServiceRequest and Task separately without nullable outer joins for PostgreSQL compatibility.
            service_request = (
                ServiceRequest.objects.select_for_update()
                .filter(request_id=request_id)
                .first()
            )
            if service_request is None:
                raise OverBudgetDeclineError(
                    "not_found",
                    "Forwarded over-budget request not found.",
                )

            task = (
                Task.objects.select_for_update()
                .filter(request_id=service_request.request_id)
                .first()
            )
            if task is None:
                raise OverBudgetDeclineError(
                    "not_found",
                    "Linked task for this request was not found.",
                )

            if (
                service_request.status != ServiceRequest.Status.FOR_VPA_APPROVAL
                or task.status != Task.Status.AWAITING_APPROVAL
            ):
                raise OverBudgetDeclineError(
                    "invalid_state",
                    "Request and linked task are not awaiting VPA approval.",
                )

            previous_request_status = service_request.status
            previous_task_status = task.status

            service_request.status = ServiceRequest.Status.DECLINED
            service_request.decline_reason = normalized_reason
            service_request.save(update_fields=["status", "decline_reason"])

            task.status = Task.Status.DISCARDED
            task.save(update_fields=["status"])

            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.VPA_DECISION,
                old_value=(
                    f"Request: {previous_request_status}; "
                    f"Task: {previous_task_status}"
                ),
                new_value=(
                    f"Request: {ServiceRequest.Status.DECLINED}; "
                    f"Task: {Task.Status.DISCARDED}"
                ),
                reason=normalized_reason[:300],
                user=vpa_user,
                request=service_request,
            )

            unit = (
                Unit.objects.select_related("secretary", "supervisor")
                .filter(unit_id=service_request.unit_id)
                .first()
                if service_request.unit_id is not None
                else None
            )
            recipient = (
                (unit.secretary if unit.secretary is not None else unit.supervisor)
                if unit is not None
                else None
            )
            if _is_eligible_unit_staff(recipient) and recipient is not None:
                Notification.objects.create(
                    message=_format_over_budget_decline_notification(
                        request_number=service_request.request_number,
                        task_id=task.task_id,
                        decline_reason=normalized_reason,
                    ),
                    user=recipient,
                    request=service_request,
                )
    except OverBudgetDeclineError:
        raise
    except DatabaseError as exc:
        logger.exception(
            "Failed to decline over-budget request",
            extra={"vpa_user_id": vpa_user.user_id, "request_id": request_id},
        )
        raise OverBudgetDeclineError("save_failed", DECLINE_NOT_SAVED_MESSAGE) from exc

    logger.info(
        "Over-budget request declined by VPA",
        extra={
            "vpa_user_id": vpa_user.user_id,
            "request_id": service_request.request_id,
            "request_number": service_request.request_number,
            "task_id": task.task_id,
        },
    )
    return service_request, task


def _format_over_budget_approval_notification(
    *,
    request_number: str,
    task_id: int,
) -> str:
    """Format an over-budget approval notification within the 200-character DR-056 limit."""
    return (
        f"{request_number} (Task #{task_id}) Approved by VPA: "
        f"Request Processed, Task Pending for crew assignment."
    )[:200]


def approve_over_budget_request(
    *,
    vpa_user: UserAccount,
    request_id: int,
) -> tuple[ServiceRequest, Task]:
    """Atomically approve a forwarded over-budget request-task, audit, and notify Unit staff (FR-005, FR-042, IF-010)."""
    if (
        vpa_user.role != UserAccount.Role.VPA
        or not vpa_user.is_active
        or vpa_user.account_status != UserAccount.AccountStatus.ACTIVE
    ):
        raise OverBudgetApprovalError(
            "invalid_actor",
            "Only an active VPA may approve an over-budget request.",
        )

    try:
        with transaction.atomic():
            # Lock ServiceRequest and Task separately without nullable outer joins for PostgreSQL compatibility.
            service_request = (
                ServiceRequest.objects.select_for_update()
                .filter(request_id=request_id)
                .first()
            )
            if service_request is None:
                raise OverBudgetApprovalError(
                    "not_found",
                    "Forwarded over-budget request not found.",
                )

            task = (
                Task.objects.select_for_update()
                .filter(request_id=service_request.request_id)
                .first()
            )
            if task is None:
                raise OverBudgetApprovalError(
                    "not_found",
                    "Linked task for this request was not found.",
                )

            if (
                service_request.status != ServiceRequest.Status.FOR_VPA_APPROVAL
                or task.status != Task.Status.AWAITING_APPROVAL
            ):
                raise OverBudgetApprovalError(
                    "invalid_state",
                    "Request and linked task are not awaiting VPA approval.",
                )

            previous_request_status = service_request.status
            previous_task_status = task.status

            service_request.status = ServiceRequest.Status.PROCESSED
            service_request.save(update_fields=["status"])

            task.status = Task.Status.PENDING
            task.save(update_fields=["status"])

            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.VPA_DECISION,
                old_value=(
                    f"Request: {previous_request_status}; "
                    f"Task: {previous_task_status}"
                ),
                new_value=(
                    f"Request: {ServiceRequest.Status.PROCESSED}; "
                    f"Task: {Task.Status.PENDING}"
                ),
                reason=(
                    f"VPA approved over-budget request {service_request.request_number} "
                    f"(Task #{task.task_id})"
                )[:300],
                user=vpa_user,
                request=service_request,
            )

            unit = (
                Unit.objects.select_related("secretary", "supervisor")
                .filter(unit_id=service_request.unit_id)
                .first()
                if service_request.unit_id is not None
                else None
            )
            recipient = (
                (unit.secretary if unit.secretary is not None else unit.supervisor)
                if unit is not None
                else None
            )
            if _is_eligible_unit_staff(recipient) and recipient is not None:
                Notification.objects.create(
                    message=_format_over_budget_approval_notification(
                        request_number=service_request.request_number,
                        task_id=task.task_id,
                    ),
                    user=recipient,
                    request=service_request,
                )
    except OverBudgetApprovalError:
        raise
    except DatabaseError as exc:
        logger.exception(
            "Failed to approve over-budget request",
            extra={"vpa_user_id": vpa_user.user_id, "request_id": request_id},
        )
        raise OverBudgetApprovalError("save_failed", APPROVAL_NOT_SAVED_MESSAGE) from exc

    logger.info(
        "Over-budget request approved by VPA",
        extra={
            "vpa_user_id": vpa_user.user_id,
            "request_id": service_request.request_id,
            "request_number": service_request.request_number,
            "task_id": task.task_id,
        },
    )
    return service_request, task


def approve_requester_registration(
    *,
    vpa_user: UserAccount,
    requester_id: int,
) -> UserAccount:
    """Atomically activate a PENDING requester account and write a VPA_DECISION audit entry (FR-009, FR-042, AS-14)."""
    try:
        with transaction.atomic():
            requester = (
                UserAccount.objects.select_for_update()
                .filter(
                    user_id=requester_id,
                    role=UserAccount.Role.REQUESTER,
                    is_active=True,
                )
                .first()
            )
            if requester is None:
                raise RequesterApprovalError(
                    "not_found",
                    "Pending requester account not found.",
                )

            if requester.account_status != UserAccount.AccountStatus.PENDING:
                raise RequesterApprovalError(
                    "invalid_state",
                    "Requester account is not pending approval.",
                )

            previous_status = requester.account_status
            requester.account_status = UserAccount.AccountStatus.ACTIVE
            requester.save(update_fields=["account_status"])

            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.VPA_DECISION,
                old_value=previous_status,
                new_value=UserAccount.AccountStatus.ACTIVE,
                reason=f"Approved requester registration for {requester.login_id}"[:300],
                user=vpa_user,
            )
    except RequesterApprovalError:
        raise
    except DatabaseError as exc:
        logger.exception(
            "Failed to save requester registration approval",
            extra={
                "vpa_user_id": vpa_user.user_id,
                "requester_id": requester_id,
            },
        )
        raise RequesterApprovalError("save_failed", APPROVAL_NOT_SAVED_MESSAGE) from exc

    logger.info(
        "Requester registration approved",
        extra={
            "vpa_user_id": vpa_user.user_id,
            "requester_id": requester.user_id,
            "login_id": requester.login_id,
        },
    )
    return requester


def reject_requester_registration(
    *,
    vpa_user: UserAccount,
    requester_id: int,
    rejection_reason: str,
) -> UserAccount:
    """Atomically reject a PENDING requester with a mandatory reason and VPA_DECISION audit (FR-010, DR-013, DR-083, FR-042)."""
    normalized_reason = rejection_reason.strip()
    if not normalized_reason:
        raise RequesterRejectionError("reason_required", REJECTION_REASON_REQUIRED_MESSAGE)
    if len(normalized_reason) > REJECTION_REASON_MAX_LENGTH:
        raise RequesterRejectionError("reason_too_long", REJECTION_REASON_TOO_LONG_MESSAGE)

    try:
        with transaction.atomic():
            requester = (
                UserAccount.objects.select_for_update()
                .filter(
                    user_id=requester_id,
                    role=UserAccount.Role.REQUESTER,
                    is_active=True,
                )
                .first()
            )
            if requester is None:
                raise RequesterRejectionError(
                    "not_found",
                    "Pending requester account not found.",
                )

            if requester.account_status != UserAccount.AccountStatus.PENDING:
                raise RequesterRejectionError(
                    "invalid_state",
                    "Requester account is not pending approval.",
                )

            previous_status = requester.account_status
            requester.account_status = UserAccount.AccountStatus.REJECTED
            requester.rejection_reason = normalized_reason
            requester.save(update_fields=["account_status", "rejection_reason"])

            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.VPA_DECISION,
                old_value=previous_status,
                new_value=UserAccount.AccountStatus.REJECTED,
                reason=normalized_reason,
                user=vpa_user,
            )
    except RequesterRejectionError:
        raise
    except DatabaseError as exc:
        logger.exception(
            "Failed to save requester registration rejection",
            extra={
                "vpa_user_id": vpa_user.user_id,
                "requester_id": requester_id,
            },
        )
        raise RequesterRejectionError("save_failed", REJECTION_NOT_SAVED_MESSAGE) from exc

    logger.info(
        "Requester registration rejected",
        extra={
            "vpa_user_id": vpa_user.user_id,
            "requester_id": requester.user_id,
            "login_id": requester.login_id,
        },
    )
    return requester
