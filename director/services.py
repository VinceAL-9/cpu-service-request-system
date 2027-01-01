"""Services for the Unit Director interface (IF-011, SRS v3.1: FR-052..FR-054, FR-076..FR-078)."""

from datetime import datetime
import logging

from django.db import DatabaseError, transaction
from django.db.models import QuerySet
from django.utils import timezone

from core.approvals import (
    APPROVAL_NOT_SAVED_MESSAGE,
    DECLINE_NOT_SAVED_MESSAGE,
    DECLINE_REASON_MAX_LENGTH,
    DECLINE_REASON_REQUIRED_MESSAGE,
    DECLINE_REASON_TOO_LONG_MESSAGE,
    EscalatedRequestError,
    RequesterApprovalError,
    RequesterRejectionError,
    TaskPriorityOverrideError,
    approve_escalated_request,
    approve_pending_requester,
    decline_escalated_request,
    get_director_monitoring_overview,
    get_unit_monitoring_data,
    list_escalated_requests_for_level,
    list_pending_requester_registrations,
    notify_active_vpas,
    override_open_task_priority,
    reject_pending_requester,
)
from core.auth import AuthResult, authenticate_account_with_cooldown
from core.models import (
    AuditLogEntry,
    EscalationLevel,
    Notification,
    ServiceRequest,
    Task,
    Unit,
    UserAccount,
)
from core.routing import list_director_triage_inbox
from core.templatetags.ui import format_manila_datetime
from core.triage import (
    REQUEST_TYPE_VALUES,
    SLA_PRIORITY_VALUES,
    TRIAGE_CATEGORY_VALUES,
    calculate_target_completion,
    resolve_unit_in_charge_name,
    unit_has_active_supervisor,
)

logger = logging.getLogger(__name__)

TRIAGE_NOT_SAVED_MESSAGE = "Routing could not be saved. Try again."
MISSING_IN_CHARGE_MESSAGE = "Please enter a point-of-contact name for this unit."
ESCALATION_NOTE_MAX_LENGTH = 500
ESCALATION_NOTE_REQUIRED_MESSAGE = "Please enter an escalation note."
ESCALATION_NOTE_TOO_LONG_MESSAGE = "Escalation note must be at most 500 characters."
ESCALATION_NOT_SAVED_MESSAGE = "Escalation could not be saved. Try again."
_TRIAGE_ROLES = frozenset({UserAccount.Role.UNIT_DIRECTOR, UserAccount.Role.VPA})


class DirectorEscalationError(Exception):
    """Domain or persistence error raised when escalating a request/task to the VPA fails (FR-078)."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


class TriageRoutingError(Exception):
    """Domain or persistence error raised when Phase 3 triage routing fails (FR-076, FR-077)."""

    def __init__(
        self,
        error_code: str,
        message: str,
        *,
        field_errors: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.field_errors: dict[str, str] = dict(field_errors or {})


__all__ = [
    "APPROVAL_NOT_SAVED_MESSAGE",
    "DECLINE_NOT_SAVED_MESSAGE",
    "DECLINE_REASON_MAX_LENGTH",
    "DECLINE_REASON_REQUIRED_MESSAGE",
    "DECLINE_REASON_TOO_LONG_MESSAGE",
    "DirectorEscalationError",
    "ESCALATION_NOTE_MAX_LENGTH",
    "ESCALATION_NOTE_REQUIRED_MESSAGE",
    "ESCALATION_NOTE_TOO_LONG_MESSAGE",
    "ESCALATION_NOT_SAVED_MESSAGE",
    "EscalatedRequestError",
    "MISSING_IN_CHARGE_MESSAGE",
    "RequesterApprovalError",
    "RequesterRejectionError",
    "TRIAGE_NOT_SAVED_MESSAGE",
    "TaskPriorityOverrideError",
    "TriageRoutingError",
    "authenticate_director",
    "director_approve_escalated",
    "director_approve_requester",
    "director_decline_escalated",
    "director_override_task_priority",
    "director_reject_requester",
    "escalate_to_vpa",
    "get_director_monitoring_overview",
    "get_director_unit_monitoring_data",
    "list_director_escalated_approvals",
    "list_director_pending_requesters",
    "list_incoming_triage_requests",
    "list_other_units_requests",
    "list_triageable_units",
    "triage_and_route_request",
]


def authenticate_director(
    *,
    login_id: str,
    passcode: str,
    path: str = "/director/login/",
) -> AuthResult:
    """Authenticate an active Unit Director with Employee ID + dynamic passcode and 5s cooldown (FR-047, NFR-014, NFR-017)."""
    normalized_login_id = (login_id or "").strip()
    return authenticate_account_with_cooldown(
        login_id=normalized_login_id,
        passcode=passcode,
        allowed_roles=frozenset({UserAccount.Role.UNIT_DIRECTOR}),
        path=path,
        label="Unit Director login",
    )


def list_director_pending_requesters() -> QuerySet[UserAccount]:
    """Return active PENDING requester registrations for IF-011 (FR-052, FR-053)."""
    return list_pending_requester_registrations()


def list_director_escalated_approvals() -> QuerySet[ServiceRequest]:
    """Return FOR APPROVAL requests escalated to the Unit Director (FR-052)."""
    return list_escalated_requests_for_level(EscalationLevel.DIRECTOR)


def get_director_unit_monitoring_data(
    unit_id: int,
    *,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, object] | None:
    """Return zero-crew-PII monitoring data for a specific Service Unit (FR-080, NFR-012, NFR-016)."""
    return get_unit_monitoring_data(unit_id, limit=limit, offset=offset)


def director_approve_requester(*, actor: UserAccount, user_id: int) -> UserAccount:
    """Approve a PENDING requester registration via shared IF-011 service (FR-053)."""
    return approve_pending_requester(actor=actor, user_id=user_id)


def director_reject_requester(
    *,
    actor: UserAccount,
    user_id: int,
    rejection_reason: str,
) -> UserAccount:
    """Reject a PENDING requester registration via shared IF-011 service (FR-054)."""
    return reject_pending_requester(actor=actor, user_id=user_id, rejection_reason=rejection_reason)


def director_approve_escalated(
    *,
    actor: UserAccount,
    request_id: int,
) -> tuple[ServiceRequest, Task | None]:
    """Approve a Director-escalated FOR APPROVAL request-task via shared IF-011 service (FR-050)."""
    return approve_escalated_request(actor=actor, request_id=request_id)


def director_decline_escalated(
    *,
    actor: UserAccount,
    request_id: int,
    decline_reason: str,
) -> tuple[ServiceRequest, Task | None]:
    """Decline a Director-escalated FOR APPROVAL request-task with mandatory reason via shared IF-011 service (FR-048)."""
    return decline_escalated_request(
        actor=actor,
        request_id=request_id,
        decline_reason=decline_reason,
    )


def director_override_task_priority(
    *,
    actor: UserAccount,
    task_id: int,
    priority_level: str,
    reason: str = "",
) -> Task:
    """Override an open task's layered SLA priority as Unit Director (or VPA) with atomic audit logging (FR-074)."""
    if actor.role not in _TRIAGE_ROLES:
        raise TaskPriorityOverrideError(
            "invalid_actor",
            "Only Unit Director or VPA accounts may override task priority from IF-011.",
        )
    return override_open_task_priority(
        actor=actor,
        task_id=task_id,
        priority_level=priority_level,
        reason=reason,
    )


def list_incoming_triage_requests() -> QuerySet[ServiceRequest]:
    """Return SUBMITTED requests queued in the Unit Director Phase 3 triage inbox (FR-059, FR-076)."""
    return list_director_triage_inbox()


def list_triageable_units() -> QuerySet[Unit]:
    """Return active Service Units available for Phase 3 triage routing (FR-076, FR-077)."""
    return (
        Unit.objects.select_related("supervisor", "secretary")
        .filter(is_active=True)
        .order_by("supervision_group", "name", "unit_id")
    )


def list_other_units_requests(
    *,
    unit_id: int | None = None,
    priority_level: str = "",
) -> QuerySet[ServiceRequest]:
    """Return requests routed to Other Units outside active V1 FMS scope (FR-077)."""
    qs = (
        ServiceRequest.objects.select_related("unit", "unit__supervisor", "office", "building", "routed_by")
        .filter(unit__supervision_group=Unit.SupervisionGroup.OTHER_UNITS)
        .exclude(status=ServiceRequest.Status.SUBMITTED)
        .order_by("-triaged_at", "-submitted_at", "-request_id")
    )
    if unit_id is not None:
        qs = qs.filter(unit_id=unit_id)
    if priority_level in SLA_PRIORITY_VALUES:
        qs = qs.filter(triage_priority=priority_level)
    return qs


def _resolve_unit_notification_recipient(unit: Unit) -> UserAccount | None:
    """Return active Unit Secretary or Supervisor to notify when a request is routed to unit."""
    for candidate in (unit.secretary, unit.supervisor):
        if (
            candidate is not None
            and candidate.role == UserAccount.Role.UNIT_STAFF
            and candidate.is_active
            and candidate.account_status == UserAccount.AccountStatus.ACTIVE
        ):
            return candidate
    return None


def triage_and_route_request(
    *,
    actor: UserAccount,
    request_id: int,
    request_type: str,
    triage_category: str,
    priority_level: str,
    unit: Unit | None,
    other_unit_contact: str = "",
    manual_target_completion: datetime | None = None,
) -> ServiceRequest:
    """Classify a SUBMITTED request, auto-calculate working-day SLA targetCompletion, and route to unit (FR-076, FR-077)."""
    if actor.role not in _TRIAGE_ROLES:
        raise TriageRoutingError("invalid_actor", "Only Unit Director or VPA accounts may triage service requests.")

    field_errors: dict[str, str] = {}
    norm_type = (request_type or "").strip()
    if norm_type not in REQUEST_TYPE_VALUES:
        field_errors["request_type"] = "Please select a request type."

    norm_cat = (triage_category or "").strip()
    if norm_cat not in TRIAGE_CATEGORY_VALUES:
        field_errors["triage_category"] = "Please select a category."

    norm_prio = (priority_level or "").strip()
    if norm_prio not in SLA_PRIORITY_VALUES:
        field_errors["priority_level"] = "Please select a priority level."

    resolved_unit: Unit | None = None
    if isinstance(unit, Unit) and unit.pk is not None:
        resolved_unit = (
            Unit.objects.select_related("supervisor", "secretary")
            .filter(unit_id=unit.unit_id, is_active=True)
            .first()
        )
    if resolved_unit is None:
        field_errors["unit"] = "Please select a responsible unit."

    norm_contact = (other_unit_contact or "").strip()
    if len(norm_contact) > 100:
        field_errors["other_unit_contact"] = "Point-of-contact name must be at most 100 characters."
    elif resolved_unit is not None and not unit_has_active_supervisor(resolved_unit) and not norm_contact:
        field_errors["other_unit_contact"] = MISSING_IN_CHARGE_MESSAGE

    if field_errors:
        raise TriageRoutingError(
            "validation_error",
            next(iter(field_errors.values())),
            field_errors=field_errors,
        )

    assert resolved_unit is not None
    stored_contact = (
        norm_contact
        if (resolved_unit.supervision_group == Unit.SupervisionGroup.OTHER_UNITS or not unit_has_active_supervisor(resolved_unit))
        else ""
    )

    try:
        with transaction.atomic():
            service_request = (
                ServiceRequest.objects.select_for_update()
                .filter(request_id=request_id)
                .first()
            )
            if service_request is None:
                raise TriageRoutingError("not_found", "Service request not found.")
            if service_request.status != ServiceRequest.Status.SUBMITTED:
                raise TriageRoutingError(
                    "invalid_state",
                    "Only SUBMITTED service requests can be triaged and routed.",
                )

            try:
                target_dt = calculate_target_completion(
                    service_request.submitted_at,
                    norm_prio,
                    manual_target=manual_target_completion,
                )
            except ValueError as exc:
                raise TriageRoutingError(
                    "validation_error",
                    str(exc),
                    field_errors={"priority_level": str(exc)},
                ) from exc

            now_dt = timezone.now()
            triaged_dt = now_dt if now_dt >= service_request.submitted_at else service_request.submitted_at
            previous_status = service_request.status

            service_request.request_type = norm_type
            service_request.triage_category = norm_cat
            service_request.triage_priority = norm_prio
            service_request.unit = resolved_unit
            service_request.other_unit_contact = stored_contact
            service_request.routed_by = actor
            service_request.triaged_at = triaged_dt
            service_request.target_completion_at = target_dt
            service_request.status = ServiceRequest.Status.ROUTED
            service_request.save(
                update_fields=[
                    "request_type",
                    "triage_category",
                    "triage_priority",
                    "unit",
                    "other_unit_contact",
                    "routed_by",
                    "triaged_at",
                    "target_completion_at",
                    "status",
                ]
            )

            in_charge = resolve_unit_in_charge_name(resolved_unit, stored_contact)
            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.TRIAGE_ROUTING,
                old_value=previous_status,
                new_value=(
                    f"{ServiceRequest.Status.ROUTED} -> {resolved_unit.name} "
                    f"[{norm_type} | {norm_cat} | {norm_prio} | In Charge: {in_charge} | "
                    f"Target: {format_manila_datetime(target_dt)}]"
                )[:500],
                reason=f"Phase 3 triage routing by {actor.login_id}"[:300],
                user=actor,
                request=service_request,
            )

            if resolved_unit.supervision_group == Unit.SupervisionGroup.UNDER_DIRECTOR:
                recipient = _resolve_unit_notification_recipient(resolved_unit)
                if recipient is not None:
                    Notification.objects.create(
                        message=(
                            f"{service_request.request_number} routed to {resolved_unit.name} "
                            f"({norm_prio}, target {format_manila_datetime(target_dt)})."
                        )[:200],
                        user=recipient,
                        request=service_request,
                    )
    except TriageRoutingError:
        raise
    except DatabaseError as exc:
        logger.exception("Failed to triage and route service request", extra={"request_id": request_id})
        raise TriageRoutingError("save_failed", TRIAGE_NOT_SAVED_MESSAGE) from exc

    return service_request


def escalate_to_vpa(
    *,
    actor: UserAccount,
    request_id: int,
    escalation_note: str,
) -> tuple[ServiceRequest, Task | None]:
    """Escalate a request or unit-escalated task to the VPA with mandatory note and atomic VPA notification (FR-078)."""
    if actor.role not in _TRIAGE_ROLES:
        raise DirectorEscalationError(
            "invalid_actor",
            "Only Unit Director or VPA accounts may escalate items to the VPA.",
        )

    normalized_note = (escalation_note or "").strip()
    if not normalized_note:
        raise DirectorEscalationError("reason_required", ESCALATION_NOTE_REQUIRED_MESSAGE)
    if len(normalized_note) > ESCALATION_NOTE_MAX_LENGTH:
        raise DirectorEscalationError("reason_too_long", ESCALATION_NOTE_TOO_LONG_MESSAGE)

    try:
        with transaction.atomic():
            service_request = (
                ServiceRequest.objects.select_for_update()
                .filter(request_id=request_id)
                .first()
            )
            if service_request is None:
                raise DirectorEscalationError("not_found", "Service request not found.")
            if service_request.status == ServiceRequest.Status.DECLINED:
                raise DirectorEscalationError(
                    "invalid_state",
                    "Declined service requests cannot be escalated to the VPA.",
                )

            task = (
                Task.objects.select_for_update()
                .filter(request_id=service_request.request_id)
                .first()
            )
            if task is not None and task.status in (
                Task.Status.FINISHED,
                Task.Status.CONFIRMED,
                Task.Status.DISCARDED,
            ):
                raise DirectorEscalationError(
                    "invalid_state",
                    "Closed or discarded tasks cannot be escalated to the VPA.",
                )

            prev_status = service_request.status
            prev_level = service_request.escalation_level

            service_request.status = ServiceRequest.Status.FOR_APPROVAL
            service_request.escalation_level = EscalationLevel.VPA
            service_request.escalation_reason = normalized_note
            service_request.save(
                update_fields=["status", "escalation_level", "escalation_reason"]
            )

            if task is not None:
                task.status = Task.Status.AWAITING_APPROVAL
                task.escalation_level = EscalationLevel.VPA
                task.escalation_reason = normalized_note
                task.save(
                    update_fields=["status", "escalation_level", "escalation_reason"]
                )

            AuditLogEntry.objects.create(
                action=AuditLogEntry.Action.MANUAL_ESCALATION,
                old_value=f"{prev_status} ({prev_level})"[:500],
                new_value=f"{ServiceRequest.Status.FOR_APPROVAL} ({EscalationLevel.VPA})"[:500],
                reason=normalized_note[:300],
                user=actor,
                request=service_request,
            )

            notify_active_vpas(
                service_request=service_request,
                message=(
                    f"{service_request.request_number} escalated to VPA by {actor.full_name}: "
                    f"{normalized_note}"
                ),
            )
    except DirectorEscalationError:
        raise
    except DatabaseError as exc:
        logger.exception("Failed to escalate request to VPA", extra={"request_id": request_id})
        raise DirectorEscalationError("save_failed", ESCALATION_NOT_SAVED_MESSAGE) from exc

    return service_request, task
