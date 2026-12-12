"""Requester domain services communicating strictly through core models."""

from dataclasses import dataclass
from datetime import datetime, timedelta
import logging
import math
import re

from django.conf import settings
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.core.paginator import Paginator
from django.db import DatabaseError, IntegrityError, transaction
from django.db.models import QuerySet
from django.utils import timezone

from core.approvals import enqueue_pending_requester_for_vpa_approval
from core.auth import (
    ACCESS_DENIED_MESSAGE,
    hash_passcode,
    record_denied_access,
    verify_dummy_passcode,
    verify_passcode,
)
from core.models import (
    NAME_VALIDATOR,
    AuditLogEntry,
    Building,
    Notification,
    Office,
    ServiceRequest,
    Task,
    Unit,
    UserAccount,
)
from core.routing import (
    alert_vpa_for_unrouted_request,
    generate_next_request_number,
    resolve_responsible_unit,
)

logger = logging.getLogger(__name__)

REQUESTER_PASSCODE_LENGTH: int = getattr(settings, "REQUESTER_PASSCODE_LENGTH", 15)
REQUESTER_COOLDOWN_SECONDS: int = getattr(settings, "REQUESTER_COOLDOWN_SECONDS", 5)
REQUESTER_COOLDOWN_CACHE_TTL: int = getattr(settings, "REQUESTER_COOLDOWN_CACHE_TTL", 60)
_REQUESTER_COOLDOWN_CACHE_PREFIX = "requester_login_cooldown"
REQUESTER_REQUESTS_DEFAULT_PAGE_SIZE: int = getattr(
    settings, "REQUESTER_REQUESTS_DEFAULT_PAGE_SIZE", 25
)
REQUESTER_REQUESTS_MAX_PAGE_SIZE: int = getattr(
    settings, "REQUESTER_REQUESTS_MAX_PAGE_SIZE", 100
)
FACULTY_ID_MAX_LENGTH = 20
FULL_NAME_MAX_LENGTH = 100
AFFILIATION_MAX_LENGTH = 100
STUDENT_AFFILIATION_PATTERN = re.compile(
    r"\b(students?|undergraduates?|freshm[ae]n|sophomores?|pupils?)\b",
    re.IGNORECASE,
)

FACULTY_ID_REQUIRED_MESSAGE = "Faculty ID is required."
FACULTY_ID_TOO_LONG_MESSAGE = "Faculty ID must be at most 20 characters."
DUPLICATE_FACULTY_ID_MESSAGE = "An account with this Faculty ID already exists."
FULL_NAME_REQUIRED_MESSAGE = "Full name is required."
FULL_NAME_TOO_LONG_MESSAGE = "Full name must be at most 100 characters."
FULL_NAME_INVALID_MESSAGE = "Full name may only contain letters, spaces, periods, and hyphens."
PASSCODE_LENGTH_MESSAGE = "Passcode must be exactly 15 characters long."
AFFILIATION_REQUIRED_MESSAGE = "Affiliation is required."
AFFILIATION_TOO_LONG_MESSAGE = "Affiliation must be at most 100 characters."
STUDENT_EXCLUDED_MESSAGE = (
    "Students are not eligible to register. "
    "Only deans, department heads, and faculty members may register."
)
OFFICE_REQUIRED_MESSAGE = "Please select a valid office."
REGISTRATION_NOT_SUBMITTED_MESSAGE = "Registration not submitted. Try again."

REQUEST_DETAILS_MIN_LENGTH = 10
REQUEST_DETAILS_MAX_LENGTH = 1000
ROOM_NUMBER_MAX_LENGTH = 20
OTHER_CATEGORY_TEXT_MAX_LENGTH = 100

UNIT_REQUIRED_MESSAGE = "Please select a registered service unit."
JOB_TYPE_REQUIRED_MESSAGE = "Please select a valid job type."
WORK_CATEGORY_REQUIRED_MESSAGE = "Please select a valid work category."
OTHER_CATEGORY_REQUIRED_MESSAGE = "Please specify the work category when 'Others' is selected."
OTHER_CATEGORY_TOO_LONG_MESSAGE = "Other category description must be at most 100 characters."
DETAILS_REQUIRED_MESSAGE = "Request details are required."
DETAILS_TOO_SHORT_MESSAGE = "Details must be at least 10 characters."
DETAILS_TOO_LONG_MESSAGE = "Details must be at most 1,000 characters."
ROOM_NUMBER_REQUIRED_MESSAGE = "Room number is required."
ROOM_NUMBER_TOO_LONG_MESSAGE = "Room number must be at most 20 characters."
BUILDING_REQUIRED_MESSAGE = "Please select a valid building."
REQUEST_NOT_SAVED_MESSAGE = "Service request could not be saved. Try again."


class RequesterRegistrationError(Exception):
    """Domain or persistence error raised when requester registration fails (FR-011, FR-012)."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


def _get_requester_passcode_length() -> int:
    return int(getattr(settings, "REQUESTER_PASSCODE_LENGTH", REQUESTER_PASSCODE_LENGTH))


def list_available_offices() -> QuerySet[Office]:
    """Return university offices ordered for requester registration selection (DR-063)."""
    return Office.objects.order_by("name", "office_id")


def validate_full_name(value: str) -> str:
    """Validate DR-010 full name characters and ensure at least one letter."""
    normalized = value.strip()
    if not normalized:
        raise RequesterRegistrationError("full_name_required", FULL_NAME_REQUIRED_MESSAGE)
    if len(normalized) > FULL_NAME_MAX_LENGTH:
        raise RequesterRegistrationError("full_name_too_long", FULL_NAME_TOO_LONG_MESSAGE)
    try:
        NAME_VALIDATOR(normalized)
    except ValidationError as exc:
        raise RequesterRegistrationError("full_name_invalid", FULL_NAME_INVALID_MESSAGE) from exc
    if not re.search(r"[A-Za-z]", normalized):
        raise RequesterRegistrationError("full_name_invalid", FULL_NAME_INVALID_MESSAGE)
    return normalized


def is_student_affiliation(value: str) -> bool:
    """Return True if an affiliation string indicates a student (CON-004, BR-006)."""
    return bool(STUDENT_AFFILIATION_PATTERN.search(value))


def submit_pending_registration_for_vpa_approval(requester: UserAccount) -> AuditLogEntry:
    """Submit a PENDING requester's registration details to the VPA approval list (FR-012)."""
    if (
        requester.pk is None
        or requester.role != UserAccount.Role.REQUESTER
        or not requester.is_active
        or requester.account_status != UserAccount.AccountStatus.PENDING
    ):
        raise RequesterRegistrationError(
            "invalid_state",
            "Only PENDING requester accounts can be submitted for VPA approval.",
        )

    try:
        entry = enqueue_pending_requester_for_vpa_approval(requester)
    except DatabaseError as exc:
        logger.exception(
            "Failed to add pending requester registration to VPA approval list",
            extra={
                "user_id": requester.user_id,
                "login_id": requester.login_id,
            },
        )
        raise RequesterRegistrationError(
            "approval_queue_failed",
            REGISTRATION_NOT_SUBMITTED_MESSAGE,
        ) from exc

    logger.info(
        "Requester registration added to VPA approval list",
        extra={
            "user_id": requester.user_id,
            "login_id": requester.login_id,
            "audit_log_id": entry.log_id,
        },
    )
    return entry


def register_requester(
    *,
    login_id: str,
    full_name: str,
    passcode: str,
    affiliation: str,
    office: Office | None,
    privacy_consent: bool = False,
) -> UserAccount:
    """Validate and register a PENDING Requester account with a salted passcode hash (FR-011, FR-012, NFR-005)."""
    normalized_login_id = login_id.strip() if isinstance(login_id, str) else ""
    if not normalized_login_id:
        raise RequesterRegistrationError("faculty_id_required", FACULTY_ID_REQUIRED_MESSAGE)
    if len(normalized_login_id) > FACULTY_ID_MAX_LENGTH:
        raise RequesterRegistrationError("faculty_id_too_long", FACULTY_ID_TOO_LONG_MESSAGE)

    raw_full_name = full_name if isinstance(full_name, str) else ""
    normalized_full_name = validate_full_name(raw_full_name)

    expected_passcode_length = _get_requester_passcode_length()
    if not isinstance(passcode, str) or len(passcode) != expected_passcode_length:
        raise RequesterRegistrationError("invalid_passcode_length", PASSCODE_LENGTH_MESSAGE)

    normalized_affiliation = affiliation.strip() if isinstance(affiliation, str) else ""
    if not normalized_affiliation:
        raise RequesterRegistrationError("affiliation_required", AFFILIATION_REQUIRED_MESSAGE)
    if len(normalized_affiliation) > AFFILIATION_MAX_LENGTH:
        raise RequesterRegistrationError("affiliation_too_long", AFFILIATION_TOO_LONG_MESSAGE)
    if is_student_affiliation(normalized_affiliation):
        raise RequesterRegistrationError("student_excluded", STUDENT_EXCLUDED_MESSAGE)

    if (
        not isinstance(office, Office)
        or office.pk is None
        or not Office.objects.filter(office_id=office.office_id).exists()
    ):
        raise RequesterRegistrationError("office_required", OFFICE_REQUIRED_MESSAGE)

    if UserAccount.objects.filter(login_id__iexact=normalized_login_id).exists():
        raise RequesterRegistrationError("duplicate_faculty_id", DUPLICATE_FACULTY_ID_MESSAGE)

    passcode_hash = hash_passcode(passcode)

    try:
        with transaction.atomic():
            account = UserAccount.objects.create(
                login_id=normalized_login_id,
                full_name=normalized_full_name,
                passcode_hash=passcode_hash,
                role=UserAccount.Role.REQUESTER,
                affiliation=normalized_affiliation,
                account_status=UserAccount.AccountStatus.PENDING,
                is_active=True,
                office=office,
                unit=None,
                rejection_reason="",
                privacy_consent_at=timezone.now() if privacy_consent else None,
            )
    except IntegrityError as exc:
        raise RequesterRegistrationError(
            "duplicate_faculty_id",
            DUPLICATE_FACULTY_ID_MESSAGE,
        ) from exc
    except DatabaseError as exc:
        logger.exception(
            "Failed to save requester registration",
            extra={
                "login_id": normalized_login_id,
                "office_id": office.office_id,
            },
        )
        raise RequesterRegistrationError(
            "save_failed",
            REGISTRATION_NOT_SUBMITTED_MESSAGE,
        ) from exc

    submit_pending_registration_for_vpa_approval(account)

    logger.info(
        "Requester registration submitted",
        extra={
            "user_id": account.user_id,
            "login_id": account.login_id,
            "office_id": office.office_id,
            "account_status": account.account_status,
        },
    )
    return account


def get_requester_office(user: UserAccount) -> Office | None:
    """Return the university Office linked to a Requester account, or None."""
    if user.role != UserAccount.Role.REQUESTER:
        raise PermissionError("Only Requester accounts have a requester office scope.")
    if user.office_id is None:
        return None
    return user.office


@dataclass(frozen=True, slots=True)
class RequesterAuthResult:
    """Outcome of a Requester faculty ID and 15-character passcode authentication attempt."""

    authenticated: bool
    user: UserAccount | None
    cooldown_remaining_seconds: int
    error_code: str
    message: str


def _get_requester_cooldown_seconds() -> int:
    return int(getattr(settings, "REQUESTER_COOLDOWN_SECONDS", REQUESTER_COOLDOWN_SECONDS))


def _get_requester_cooldown_cache_ttl() -> int:
    return int(getattr(settings, "REQUESTER_COOLDOWN_CACHE_TTL", REQUESTER_COOLDOWN_CACHE_TTL))


def _requester_cooldown_cache_key(account_key: str) -> str:
    return f"{_REQUESTER_COOLDOWN_CACHE_PREFIX}:{account_key}"


def get_requester_cooldown_remaining(account_key: str) -> int:
    """Return whole seconds remaining in an active Requester login cooldown, or 0."""
    cache_key = _requester_cooldown_cache_key(account_key)
    cooldown_until: datetime | None = cache.get(cache_key)
    if cooldown_until is None:
        return 0

    now = timezone.now()
    remaining_seconds = (cooldown_until - now).total_seconds()
    if remaining_seconds <= 0:
        cache.delete(cache_key)
        return 0
    return max(1, math.ceil(remaining_seconds))


def trigger_requester_cooldown(account_key: str) -> int:
    """Start the configured login cooldown for the given Requester account key."""
    cooldown_seconds = _get_requester_cooldown_seconds()
    cooldown_until = timezone.now() + timedelta(seconds=cooldown_seconds)
    cache.set(
        _requester_cooldown_cache_key(account_key),
        cooldown_until,
        timeout=_get_requester_cooldown_cache_ttl(),
    )
    return cooldown_seconds


def clear_requester_cooldown(account_key: str) -> None:
    """Clear any stored Requester cooldown state for the given account key."""
    cache.delete(_requester_cooldown_cache_key(account_key))


def authenticate_requester(
    *,
    login_id: str,
    passcode: str,
    path: str = "/requester/login/",
) -> RequesterAuthResult:
    """Authenticate an ACTIVE Requester by faculty ID and 15-character passcode with 5-second cooldown (FR-013, CON-002, NFR-005, NFR-010)."""
    passcode_length = _get_requester_passcode_length()
    normalized_login_id = login_id.strip() if isinstance(login_id, str) else ""

    user: UserAccount | None = None
    if normalized_login_id:
        user = (
            UserAccount.objects.select_related("unit", "office")
            .filter(
                login_id=normalized_login_id,
                role=UserAccount.Role.REQUESTER,
            )
            .first()
        )

    account_key = (
        str(user.user_id)
        if user is not None
        else f"missing:{normalized_login_id.lower() or 'blank'}"
    )

    remaining = get_requester_cooldown_remaining(account_key)
    if remaining > 0:
        logger.warning(
            "Requester login blocked by active cooldown",
            extra={
                "account_key": account_key,
                "cooldown_remaining_seconds": remaining,
                "path": path,
            },
        )
        return RequesterAuthResult(
            authenticated=False,
            user=None,
            cooldown_remaining_seconds=remaining,
            error_code="cooldown_active",
            message=f"Too many attempts. Please wait {remaining} second(s) before trying again.",
        )

    if not normalized_login_id or not isinstance(passcode, str) or len(passcode) != passcode_length:
        verify_dummy_passcode(passcode if isinstance(passcode, str) and passcode else "invalid")
        cooldown_seconds = trigger_requester_cooldown(account_key)
        if user is not None:
            record_denied_access(
                user=user,
                path=path,
                method="POST",
                reason=f"Requester login failed: passcode must be exactly {passcode_length} characters.",
            )
        return RequesterAuthResult(
            authenticated=False,
            user=None,
            cooldown_remaining_seconds=cooldown_seconds,
            error_code="invalid_length",
            message=f"Invalid faculty ID or passcode. Please wait {cooldown_seconds} seconds before trying again.",
        )

    if user is None:
        verify_dummy_passcode(passcode)
        cooldown_seconds = trigger_requester_cooldown(account_key)
        return RequesterAuthResult(
            authenticated=False,
            user=None,
            cooldown_remaining_seconds=cooldown_seconds,
            error_code="invalid_credentials",
            message=f"Invalid faculty ID or passcode. Please wait {cooldown_seconds} seconds before trying again.",
        )

    if not verify_passcode(passcode, user.passcode_hash):
        cooldown_seconds = trigger_requester_cooldown(account_key)
        record_denied_access(
            user=user,
            path=path,
            method="POST",
            reason="Requester login failed: passcode mismatch.",
        )
        return RequesterAuthResult(
            authenticated=False,
            user=None,
            cooldown_remaining_seconds=cooldown_seconds,
            error_code="invalid_credentials",
            message=f"Invalid faculty ID or passcode. Please wait {cooldown_seconds} seconds before trying again.",
        )

    if not user.is_active or user.account_status != UserAccount.AccountStatus.ACTIVE:
        cooldown_seconds = trigger_requester_cooldown(account_key)
        record_denied_access(
            user=user,
            path=path,
            method="POST",
            reason=(
                f"Requester login failed: account status is {user.account_status} "
                f"(is_active={user.is_active})."
            ),
        )
        return RequesterAuthResult(
            authenticated=False,
            user=None,
            cooldown_remaining_seconds=cooldown_seconds,
            error_code="account_inactive",
            message=f"Account is not active. Please wait {cooldown_seconds} seconds before trying again.",
        )

    clear_requester_cooldown(account_key)
    return RequesterAuthResult(
        authenticated=True,
        user=user,
        cooldown_remaining_seconds=0,
        error_code="",
        message="",
    )


@dataclass(frozen=True, slots=True)
class RequesterRequestListPage:
    """Bounded page of service requests submitted by a Requester (FR-014, FR-018)."""

    requests: tuple[ServiceRequest, ...]
    total_count: int
    page_number: int
    total_pages: int
    has_previous: bool
    has_next: bool
    page_size: int


def list_requester_service_requests(
    user: UserAccount,
    *,
    page: int = 1,
    page_size: int | None = None,
) -> RequesterRequestListPage:
    """Return a bounded, owner-scoped page of ServiceRequests submitted by user (FR-014, FR-018, BR-11, BR-18)."""
    if user.role != UserAccount.Role.REQUESTER:
        raise PermissionError("Only Requester accounts can list their submitted service requests.")

    default_size = int(
        getattr(settings, "REQUESTER_REQUESTS_DEFAULT_PAGE_SIZE", REQUESTER_REQUESTS_DEFAULT_PAGE_SIZE)
    )
    max_size = int(
        getattr(settings, "REQUESTER_REQUESTS_MAX_PAGE_SIZE", REQUESTER_REQUESTS_MAX_PAGE_SIZE)
    )
    resolved_page_size = default_size if page_size is None or page_size <= 0 else min(page_size, max_size)

    queryset = (
        ServiceRequest.objects.select_related("office", "building", "unit", "task")
        .prefetch_related("photos")
        .filter(requester=user)
        .order_by("-submitted_at", "-request_id")
    )
    paginator = Paginator(queryset, resolved_page_size)
    page_obj = paginator.get_page(page)

    return RequesterRequestListPage(
        requests=tuple(page_obj.object_list),
        total_count=paginator.count,
        page_number=page_obj.number,
        total_pages=paginator.num_pages,
        has_previous=page_obj.has_previous(),
        has_next=page_obj.has_next(),
        page_size=resolved_page_size,
    )


class ServiceRequestAccessError(Exception):
    """Access or lookup error raised when retrieving a requester's service request fails (FR-018, NFR-011)."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


def get_requester_service_request(
    user: UserAccount,
    *,
    request_id: int,
    path: str = "",
) -> ServiceRequest:
    """Return a single ServiceRequest strictly owned by user, or audit and deny cross-requester access (FR-018, BR-018, DR-065, NFR-011)."""
    if user.role != UserAccount.Role.REQUESTER:
        raise PermissionError("Only Requester accounts can view requester service request details.")

    service_request = (
        ServiceRequest.objects.select_related("office", "building", "unit", "task")
        .prefetch_related("photos")
        .filter(request_id=request_id)
        .first()
    )
    if service_request is None:
        raise ServiceRequestAccessError("not_found", "Service request not found.")

    if service_request.requester_id != user.user_id:
        record_denied_access(
            user=user,
            path=path or f"/requester/requests/{request_id}/",
            method="GET",
            reason=f"Cross-requester IDOR access denied for request_id={request_id}",
        )
        raise ServiceRequestAccessError("forbidden", ACCESS_DENIED_MESSAGE)

    return service_request


class ServiceRequestSubmissionError(Exception):
    """Domain or persistence error raised when submitting a service request fails (FR-015)."""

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


def list_available_buildings() -> QuerySet[Building]:
    """Return campus buildings ordered for service request selection (DR-067)."""
    return Building.objects.order_by("name", "building_id")


def list_available_units() -> QuerySet[Unit]:
    """Return registered service units ordered for service request selection (FR-015, BR-003)."""
    return Unit.objects.order_by("name", "unit_id")


def submit_service_request(
    *,
    requester: UserAccount,
    unit: Unit | None = None,
    job_type: str,
    work_category: str,
    details: str,
    room_number: str,
    office: Office | None,
    building: Building | None,
    other_category_text: str = "",
) -> ServiceRequest:
    """Validate, generate SR-YYYY-NNNNN, route by job_type (or hold & alert VPA), and save SUBMITTED ServiceRequest (FR-015, FR-017, DR-020..025, DR-029..030, DR-065..068, BR-003)."""
    if requester.role != UserAccount.Role.REQUESTER:
        raise PermissionError("Only Requester accounts may submit service requests.")
    if not requester.is_active or requester.account_status != UserAccount.AccountStatus.ACTIVE:
        raise ServiceRequestSubmissionError(
            "account_inactive",
            "Only ACTIVE requester accounts may submit service requests.",
        )

    field_errors: dict[str, str] = {}

    if unit is not None and (
        not isinstance(unit, Unit)
        or unit.pk is None
        or not Unit.objects.filter(unit_id=unit.unit_id).exists()
    ):
        field_errors["unit"] = UNIT_REQUIRED_MESSAGE

    normalized_job_type = job_type.strip() if isinstance(job_type, str) else ""
    if normalized_job_type not in ServiceRequest.JobType.values:
        field_errors["job_type"] = JOB_TYPE_REQUIRED_MESSAGE

    normalized_work_category = work_category.strip() if isinstance(work_category, str) else ""
    if normalized_work_category not in ServiceRequest.WorkCategory.values:
        field_errors["work_category"] = WORK_CATEGORY_REQUIRED_MESSAGE

    normalized_other = other_category_text.strip() if isinstance(other_category_text, str) else ""
    if normalized_work_category == ServiceRequest.WorkCategory.OTHERS:
        if not normalized_other:
            field_errors["other_category_text"] = OTHER_CATEGORY_REQUIRED_MESSAGE
        elif len(normalized_other) > OTHER_CATEGORY_TEXT_MAX_LENGTH:
            field_errors["other_category_text"] = OTHER_CATEGORY_TOO_LONG_MESSAGE
    else:
        normalized_other = ""

    normalized_details = details.strip() if isinstance(details, str) else ""
    if not normalized_details:
        field_errors["details"] = DETAILS_REQUIRED_MESSAGE
    elif len(normalized_details) < REQUEST_DETAILS_MIN_LENGTH:
        field_errors["details"] = DETAILS_TOO_SHORT_MESSAGE
    elif len(normalized_details) > REQUEST_DETAILS_MAX_LENGTH:
        field_errors["details"] = DETAILS_TOO_LONG_MESSAGE

    normalized_room = room_number.strip() if isinstance(room_number, str) else ""
    if not normalized_room:
        field_errors["room_number"] = ROOM_NUMBER_REQUIRED_MESSAGE
    elif len(normalized_room) > ROOM_NUMBER_MAX_LENGTH:
        field_errors["room_number"] = ROOM_NUMBER_TOO_LONG_MESSAGE

    if (
        not isinstance(office, Office)
        or office.pk is None
        or not Office.objects.filter(office_id=office.office_id).exists()
    ):
        field_errors["office"] = OFFICE_REQUIRED_MESSAGE

    if (
        not isinstance(building, Building)
        or building.pk is None
        or not Building.objects.filter(building_id=building.building_id).exists()
    ):
        field_errors["building"] = BUILDING_REQUIRED_MESSAGE

    if field_errors:
        raise ServiceRequestSubmissionError(
            "validation_error",
            next(iter(field_errors.values())),
            field_errors=field_errors,
        )

    assert office is not None and building is not None
    routed_unit = resolve_responsible_unit(normalized_job_type)

    max_attempts = 5
    for attempt in range(max_attempts):
        try:
            with transaction.atomic():
                submitted_at = timezone.now()
                request_number = generate_next_request_number(submitted_at.year)
                service_request = ServiceRequest.objects.create(
                    request_number=request_number,
                    job_type=normalized_job_type,
                    work_category=normalized_work_category,
                    other_category_text=normalized_other,
                    details=normalized_details,
                    room_number=normalized_room,
                    source=ServiceRequest.Source.WEB,
                    is_emergency=False,
                    status=ServiceRequest.Status.SUBMITTED,
                    submitted_at=submitted_at,
                    requester=requester,
                    office=office,
                    building=building,
                    unit=routed_unit,
                )
                if routed_unit is not None:
                    AuditLogEntry.objects.create(
                        action=AuditLogEntry.Action.STATUS_CHANGE,
                        old_value="",
                        new_value=ServiceRequest.Status.SUBMITTED,
                        reason=(
                            f"Service request {service_request.request_number} submitted "
                            f"and routed to {routed_unit.name}"
                        )[:300],
                        user=requester,
                        request=service_request,
                    )
                else:
                    alert_vpa_for_unrouted_request(service_request)
                    AuditLogEntry.objects.create(
                        action=AuditLogEntry.Action.STATUS_CHANGE,
                        old_value="",
                        new_value="Held: awaiting VPA routing",
                        reason=(
                            f"No registered unit handles job type '{normalized_job_type}'; "
                            "VPA alerted."
                        )[:300],
                        user=requester,
                        request=service_request,
                    )
            break
        except IntegrityError as exc:
            if attempt == max_attempts - 1:
                logger.exception(
                    "Failed to generate unique service request number",
                    extra={
                        "requester_id": requester.user_id,
                        "unit_id": routed_unit.unit_id if routed_unit else None,
                    },
                )
                raise ServiceRequestSubmissionError(
                    "save_failed",
                    REQUEST_NOT_SAVED_MESSAGE,
                ) from exc
        except DatabaseError as exc:
            logger.exception(
                "Failed to save service request",
                extra={
                    "requester_id": requester.user_id,
                    "unit_id": routed_unit.unit_id if routed_unit else None,
                },
            )
            raise ServiceRequestSubmissionError(
                "save_failed",
                REQUEST_NOT_SAVED_MESSAGE,
            ) from exc

    logger.info(
        "Service request submitted",
        extra={
            "request_id": service_request.request_id,
            "request_number": service_request.request_number,
            "requester_id": requester.user_id,
            "unit_id": routed_unit.unit_id if routed_unit else None,
            "held": routed_unit is None,
        },
    )
    return service_request


def list_requester_notifications(
    requester: UserAccount,
    *,
    limit: int = 20,
) -> QuerySet[Notification]:
    """Return recent in-system notifications owned by the given requester (IF-010, FR-019, DR-075)."""
    if requester.role != UserAccount.Role.REQUESTER:
        raise PermissionError("Only Requester accounts may view requester notifications.")
    bounded_limit = max(1, min(limit, 100))
    return (
        Notification.objects.select_related("request")
        .filter(user=requester)
        .order_by("-created_at", "-notification_id")[:bounded_limit]
    )


TASK_FEEDBACK_MAX_LENGTH = 500  # AS-10, DR-033
DEFAULT_SATISFACTION_RATING = Task.SatisfactionRating.FAIR  # FR-020, DR-032
INVALID_SATISFACTION_RATING_MESSAGE = "Please select a valid satisfaction rating."
FEEDBACK_TOO_LONG_MESSAGE = "Feedback must be at most 500 characters."
CONFIRMATION_NOT_SAVED_MESSAGE = "Confirmation not saved. Try again."


class TaskConfirmationError(Exception):
    """Domain or persistence error raised when confirming a Finished task fails (FR-020, BR-009)."""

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


def confirm_finished_task(
    *,
    requester: UserAccount,
    request_id: int,
    satisfaction_rating: str = "",
    feedback: str = "",
    path: str = "",
) -> Task:
    """Atomically confirm a Finished task with rating (default Fair), optional feedback, and audit log (FR-020, BR-009, BR-013, DR-032 to DR-034, FR-042)."""
    if (
        requester.role != UserAccount.Role.REQUESTER
        or not requester.is_active
        or requester.account_status != UserAccount.AccountStatus.ACTIVE
    ):
        raise PermissionError("Only active Requester accounts may confirm finished tasks.")

    raw_rating = satisfaction_rating.strip() if isinstance(satisfaction_rating, str) else ""
    if not raw_rating:
        resolved_rating = DEFAULT_SATISFACTION_RATING
    elif raw_rating not in Task.SatisfactionRating.values:
        raise TaskConfirmationError(
            "invalid_rating",
            INVALID_SATISFACTION_RATING_MESSAGE,
            field_errors={"satisfaction_rating": INVALID_SATISFACTION_RATING_MESSAGE},
        )
    else:
        resolved_rating = raw_rating

    normalized_feedback = feedback.strip() if isinstance(feedback, str) else ""
    if len(normalized_feedback) > TASK_FEEDBACK_MAX_LENGTH:
        raise TaskConfirmationError(
            "feedback_too_long",
            FEEDBACK_TOO_LONG_MESSAGE,
            field_errors={"feedback": FEEDBACK_TOO_LONG_MESSAGE},
        )

    forbidden_request_number: str | None = None
    try:
        with transaction.atomic():
            # Lock ServiceRequest and Task separately without nullable outer joins for PostgreSQL compatibility.
            service_request = (
                ServiceRequest.objects.select_for_update()
                .filter(request_id=request_id)
                .first()
            )
            if service_request is None:
                raise TaskConfirmationError("not_found", "Service request not found.")

            if service_request.requester_id != requester.user_id:
                forbidden_request_number = service_request.request_number
            else:
                task = (
                    Task.objects.select_for_update()
                    .filter(request_id=service_request.request_id)
                    .first()
                )
                if task is None or task.status != Task.Status.FINISHED:
                    raise TaskConfirmationError(
                        "invalid_state",
                        "Only Finished tasks can be confirmed.",
                    )

                confirmed_date = timezone.localdate()
                if task.actual_finish is not None and confirmed_date < task.actual_finish:
                    confirmed_date = task.actual_finish

                previous_status = task.status
                task.satisfaction_rating = resolved_rating
                task.feedback = normalized_feedback
                task.confirmed_at = confirmed_date
                task.status = Task.Status.CONFIRMED
                task.save(
                    update_fields=[
                        "satisfaction_rating",
                        "feedback",
                        "confirmed_at",
                        "status",
                    ]
                )

                AuditLogEntry.objects.create(
                    action=AuditLogEntry.Action.STATUS_CHANGE,
                    old_value=previous_status,
                    new_value=Task.Status.CONFIRMED,
                    reason=(
                        f"Requester confirmed Task #{task.task_id} "
                        f"({service_request.request_number}) with rating '{resolved_rating}'"
                    )[:300],
                    user=requester,
                    request=service_request,
                )
    except TaskConfirmationError:
        raise
    except DatabaseError as exc:
        logger.exception(
            "Failed to confirm finished task",
            extra={
                "requester_id": requester.user_id,
                "request_id": request_id,
            },
        )
        raise TaskConfirmationError("save_failed", CONFIRMATION_NOT_SAVED_MESSAGE) from exc

    if forbidden_request_number is not None:
        record_denied_access(
            user=requester,
            path=path or f"/requester/requests/{request_id}/confirm/",
            method="POST",
            reason=(
                f"Requester {requester.login_id} attempted to confirm "
                f"another requester's request {forbidden_request_number}."
            ),
        )
        raise TaskConfirmationError("forbidden", ACCESS_DENIED_MESSAGE)

    logger.info(
        "Finished task confirmed by requester",
        extra={
            "requester_id": requester.user_id,
            "request_id": service_request.request_id,
            "task_id": task.task_id,
            "satisfaction_rating": task.satisfaction_rating,
        },
    )
    return task


TASK_DENIAL_REASON_MAX_LENGTH = 500  # DR-087
DENIAL_REASON_REQUIRED_MESSAGE = "Please enter a denial reason."
DENIAL_REASON_TOO_LONG_MESSAGE = "Denial reason must be at most 500 characters."
DENIAL_NOT_SAVED_MESSAGE = "Denial not saved. Try again."


class TaskDenialError(Exception):
    """Domain or persistence error raised when denying a Finished task fails (FR-021, DR-087)."""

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


def _format_task_denied_notification_message(
    *,
    request_number: str,
    task_id: int,
    denial_reason: str,
) -> str:
    """Format a task-denial notification for the unit supervisor within the 200-char DR-056 limit."""
    prefix = f"{request_number} (Task #{task_id}) completion denied (status Pending): "
    max_reason_len = 200 - len(prefix)
    if len(denial_reason) <= max_reason_len:
        return f"{prefix}{denial_reason}"
    return f"{prefix}{denial_reason[: max_reason_len - 3]}..."


def deny_finished_task(
    *,
    requester: UserAccount,
    request_id: int,
    denial_reason: str,
    path: str = "",
) -> Task:
    """Atomically deny a Finished task with mandatory reason, reset to Pending, audit, and notify unit supervisor (FR-021, DR-087, FR-042, IF-010)."""
    if (
        requester.role != UserAccount.Role.REQUESTER
        or not requester.is_active
        or requester.account_status != UserAccount.AccountStatus.ACTIVE
    ):
        raise PermissionError("Only active Requester accounts may deny finished tasks.")

    normalized_reason = denial_reason.strip() if isinstance(denial_reason, str) else ""
    if not normalized_reason:
        raise TaskDenialError(
            "reason_required",
            DENIAL_REASON_REQUIRED_MESSAGE,
            field_errors={"denial_reason": DENIAL_REASON_REQUIRED_MESSAGE},
        )
    if len(normalized_reason) > TASK_DENIAL_REASON_MAX_LENGTH:
        raise TaskDenialError(
            "reason_too_long",
            DENIAL_REASON_TOO_LONG_MESSAGE,
            field_errors={"denial_reason": DENIAL_REASON_TOO_LONG_MESSAGE},
        )

    forbidden_request_number: str | None = None
    try:
        with transaction.atomic():
            # Lock ServiceRequest and Task separately without nullable outer joins for PostgreSQL compatibility.
            service_request = (
                ServiceRequest.objects.select_for_update()
                .filter(request_id=request_id)
                .first()
            )
            if service_request is None:
                raise TaskDenialError("not_found", "Service request not found.")

            if service_request.requester_id != requester.user_id:
                forbidden_request_number = service_request.request_number
            else:
                task = (
                    Task.objects.select_for_update()
                    .filter(request_id=service_request.request_id)
                    .first()
                )
                if task is None or task.status != Task.Status.FINISHED:
                    raise TaskDenialError(
                        "invalid_state",
                        "Only Finished tasks can be denied.",
                    )

                previous_status = task.status
                task.denial_reason = normalized_reason
                task.status = Task.Status.PENDING
                task.save(update_fields=["denial_reason", "status"])

                AuditLogEntry.objects.create(
                    action=AuditLogEntry.Action.STATUS_CHANGE,
                    old_value=previous_status,
                    new_value=Task.Status.PENDING,
                    reason=normalized_reason[:300],
                    user=requester,
                    request=service_request,
                )

                unit = (
                    Unit.objects.select_related("supervisor")
                    .filter(unit_id=service_request.unit_id)
                    .first()
                    if service_request.unit_id is not None
                    else None
                )
                supervisor = unit.supervisor if unit is not None else None
                if (
                    supervisor is not None
                    and supervisor.role == UserAccount.Role.UNIT_STAFF
                    and supervisor.is_active
                    and supervisor.account_status == UserAccount.AccountStatus.ACTIVE
                ):
                    Notification.objects.create(
                        message=_format_task_denied_notification_message(
                            request_number=service_request.request_number,
                            task_id=task.task_id,
                            denial_reason=normalized_reason,
                        ),
                        user=supervisor,
                        request=service_request,
                    )
    except TaskDenialError:
        raise
    except DatabaseError as exc:
        logger.exception(
            "Failed to deny finished task",
            extra={
                "requester_id": requester.user_id,
                "request_id": request_id,
            },
        )
        raise TaskDenialError("save_failed", DENIAL_NOT_SAVED_MESSAGE) from exc

    if forbidden_request_number is not None:
        record_denied_access(
            user=requester,
            path=path or f"/requester/requests/{request_id}/deny/",
            method="POST",
            reason=(
                f"Requester {requester.login_id} attempted to deny "
                f"another requester's request {forbidden_request_number}."
            ),
        )
        raise TaskDenialError("forbidden", ACCESS_DENIED_MESSAGE)

    logger.info(
        "Finished task denied by requester",
        extra={
            "requester_id": requester.user_id,
            "request_id": service_request.request_id,
            "task_id": task.task_id,
        },
    )
    return task
