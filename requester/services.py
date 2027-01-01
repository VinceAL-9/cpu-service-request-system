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
    AuthResult,
    authenticate_account_with_cooldown,
    hash_passcode,
    record_denied_access,
    validate_passcode_complexity,
)
from core.models import (
    NAME_VALIDATOR,
    AuditLogEntry,
    Building,
    Notification,
    Office,
    RequestPhoto,
    ServiceRequest,
    Task,
    Unit,
    UserAccount,
)
from core.routing import (
    enqueue_request_for_director_triage,
    generate_next_request_number,
)
from core.storage import (
    PhotoUploadError,
    PhotoValidationError,
    UploadedFileLike,
    ValidatedPhoto,
    upload_photo_to_cloudinary,
    validate_photo_upload,
)

logger = logging.getLogger(__name__)

REQUESTER_REQUESTS_DEFAULT_PAGE_SIZE: int = getattr(
    settings, "REQUESTER_REQUESTS_DEFAULT_PAGE_SIZE", 25
)
REQUESTER_REQUESTS_MAX_PAGE_SIZE: int = getattr(
    settings, "REQUESTER_REQUESTS_MAX_PAGE_SIZE", 100
)
EMPLOYEE_ID_MAX_LENGTH = 20
NAME_PART_MAX_LENGTH = 50
AFFILIATION_MAX_LENGTH = 100
STUDENT_AFFILIATION_PATTERN = re.compile(
    r"\b(students?|undergraduates?|freshm[ae]n|sophomores?|pupils?)\b",
    re.IGNORECASE,
)

EMPLOYEE_ID_REQUIRED_MESSAGE = "Employee ID is required."
EMPLOYEE_ID_TOO_LONG_MESSAGE = "Employee ID must be at most 20 characters."
DUPLICATE_EMPLOYEE_ID_MESSAGE = "An account with this Employee ID already exists."
GIVEN_NAME_REQUIRED_MESSAGE = "Given name is required."
FAMILY_NAME_REQUIRED_MESSAGE = "Family name is required."
NAME_TOO_LONG_MESSAGE = "Name must be at most 50 characters."
NAME_INVALID_MESSAGE = "Name may only contain letters, spaces, periods, and hyphens."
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
    """Domain or persistence error raised when requester registration fails (FR-055, FR-056)."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


def list_available_offices() -> QuerySet[Office]:
    """Return university offices ordered for requester registration selection."""
    return Office.objects.order_by("name", "office_id")


def validate_name_part(value: str, *, field_label: str) -> str:
    """Validate DR-089/DR-105 split name part (1..50 chars, NAME_VALIDATOR, >= 1 letter)."""
    normalized = (value or "").strip()
    if not normalized:
        msg = GIVEN_NAME_REQUIRED_MESSAGE if "Given" in field_label else FAMILY_NAME_REQUIRED_MESSAGE
        raise RequesterRegistrationError("name_required", msg)
    if len(normalized) > NAME_PART_MAX_LENGTH:
        raise RequesterRegistrationError("name_too_long", NAME_TOO_LONG_MESSAGE)
    try:
        NAME_VALIDATOR(normalized)
    except ValidationError as exc:
        raise RequesterRegistrationError("name_invalid", NAME_INVALID_MESSAGE) from exc
    if not re.search(r"[A-Za-z]", normalized):
        raise RequesterRegistrationError("name_invalid", NAME_INVALID_MESSAGE)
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
    given_name: str,
    family_name: str,
    passcode: str,
    affiliation: str,
    office: Office | None,
    privacy_consent: bool = False,
) -> UserAccount:
    """Validate and register a PENDING Requester account with Employee ID, split names, and dynamic passcode (FR-055, FR-056)."""
    normalized_login_id = login_id.strip() if isinstance(login_id, str) else ""
    if not normalized_login_id:
        raise RequesterRegistrationError("employee_id_required", EMPLOYEE_ID_REQUIRED_MESSAGE)
    if len(normalized_login_id) > EMPLOYEE_ID_MAX_LENGTH:
        raise RequesterRegistrationError("employee_id_too_long", EMPLOYEE_ID_TOO_LONG_MESSAGE)

    norm_given = validate_name_part(given_name, field_label="Given name")
    norm_family = validate_name_part(family_name, field_label="Family name")

    passcode_errors = validate_passcode_complexity(passcode)
    if passcode_errors:
        raise RequesterRegistrationError("invalid_passcode", " ".join(passcode_errors))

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
        raise RequesterRegistrationError("duplicate_employee_id", DUPLICATE_EMPLOYEE_ID_MESSAGE)

    if not privacy_consent:
        raise RequesterRegistrationError(
            "consent_required",
            "You must consent to data processing under RA 10173 before registering.",
        )

    passcode_hash = hash_passcode(passcode)

    try:
        with transaction.atomic():
            account = UserAccount.objects.create(
                login_id=normalized_login_id,
                given_name=norm_given,
                family_name=norm_family,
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
            "duplicate_employee_id",
            DUPLICATE_EMPLOYEE_ID_MESSAGE,
        ) from exc
    except DatabaseError as exc:
        logger.exception(
            "Failed to save requester registration",
            extra={"login_id": normalized_login_id, "office_id": office.office_id},
        )
        raise RequesterRegistrationError(
            "save_failed",
            REGISTRATION_NOT_SUBMITTED_MESSAGE,
        ) from exc

    submit_pending_registration_for_vpa_approval(account)
    return account


def get_requester_office(user: UserAccount) -> Office | None:
    """Return the university Office linked to a Requester account, or None."""
    if user.role != UserAccount.Role.REQUESTER:
        raise PermissionError("Only Requester accounts have a requester office scope.")
    if user.office_id is None:
        return None
    return user.office


RequesterAuthResult = AuthResult


def authenticate_requester(
    *,
    login_id: str,
    passcode: str,
    path: str = "/requester/login/",
) -> AuthResult:
    """Authenticate an ACTIVE Requester by Employee ID and dynamic passcode with unified 5s cooldown (FR-057, NFR-017)."""
    return authenticate_account_with_cooldown(
        login_id=login_id,
        passcode=passcode,
        allowed_roles=frozenset({UserAccount.Role.REQUESTER}),
        path=path,
        label="Requester login",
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
    job_type: str = "",
    work_category: str = "",
    details: str,
    room_number: str,
    office: Office | None,
    building: Building | None,
    other_category_text: str = "",
    photo: ValidatedPhoto | UploadedFileLike | None = None,
) -> ServiceRequest:
    """Validate, optionally upload photo to Cloudinary, generate SR-YYYY-NNNNN, and queue SUBMITTED request (FR-016, FR-058, FR-059)."""
    if requester.role != UserAccount.Role.REQUESTER:
        raise PermissionError("Only Requester accounts may submit service requests.")
    if not requester.is_active or requester.account_status != UserAccount.AccountStatus.ACTIVE:
        raise ServiceRequestSubmissionError(
            "account_inactive",
            "Only ACTIVE requester accounts may submit service requests.",
        )

    field_errors: dict[str, str] = {}

    normalized_job_type = job_type.strip() if isinstance(job_type, str) else ""
    if normalized_job_type and normalized_job_type not in ServiceRequest.JobType.values:
        field_errors["job_type"] = "Please select a valid job type hint."

    normalized_work_category = work_category.strip() if isinstance(work_category, str) else ""
    if normalized_work_category and normalized_work_category not in ServiceRequest.WorkCategory.values:
        field_errors["work_category"] = "Please select a valid work category hint."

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

    validated_photo: ValidatedPhoto | None = None
    if photo is not None:
        try:
            validated_photo = (
                photo if isinstance(photo, ValidatedPhoto) else validate_photo_upload(photo)
            )
        except PhotoValidationError as exc:
            field_errors["photo"] = exc.message

    if field_errors:
        raise ServiceRequestSubmissionError(
            "validation_error",
            next(iter(field_errors.values())),
            field_errors=field_errors,
        )

    uploaded_photo_url = ""
    if validated_photo is not None:
        try:
            uploaded_photo_url = upload_photo_to_cloudinary(validated_photo)
        except PhotoUploadError as exc:
            raise ServiceRequestSubmissionError(
                "photo_upload_failed",
                exc.message,
                field_errors={"photo": exc.message},
            ) from exc

    assert office is not None and building is not None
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
                    unit=None,
                )
                if validated_photo is not None and uploaded_photo_url:
                    RequestPhoto.objects.create(
                        request=service_request,
                        file_type=validated_photo.file_type,
                        file_size_kb=validated_photo.file_size_kb,
                        image_url=uploaded_photo_url,
                        uploaded_at=submitted_at,
                    )
                AuditLogEntry.objects.create(
                    action=AuditLogEntry.Action.STATUS_CHANGE,
                    old_value="",
                    new_value=ServiceRequest.Status.SUBMITTED,
                    reason=(
                        f"Service request {service_request.request_number} submitted "
                        "to Unit Director triage queue"
                    )[:300],
                    user=requester,
                    request=service_request,
                )
            break
        except IntegrityError as exc:
            if attempt == max_attempts - 1:
                logger.exception(
                    "Failed to generate unique service request number",
                    extra={"requester_id": requester.user_id},
                )
                raise ServiceRequestSubmissionError(
                    "save_failed",
                    REQUEST_NOT_SAVED_MESSAGE,
                ) from exc
        except DatabaseError as exc:
            logger.exception(
                "Failed to save service request",
                extra={"requester_id": requester.user_id},
            )
            raise ServiceRequestSubmissionError(
                "save_failed",
                REQUEST_NOT_SAVED_MESSAGE,
            ) from exc

    enqueue_request_for_director_triage(service_request)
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


TASK_FEEDBACK_MAX_LENGTH = 500
INVALID_SATISFACTION_RATING_MESSAGE = "Please select a star rating from 1 to 5."
FEEDBACK_TOO_LONG_MESSAGE = "Feedback must be at most 500 characters."
CONFIRMATION_NOT_SAVED_MESSAGE = "Confirmation not saved. Try again."


class TaskConfirmationError(Exception):
    """Domain or persistence error raised when confirming a Finished task fails (FR-083)."""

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
    satisfaction_rating: int | str | None = None,
    feedback: str = "",
    path: str = "",
) -> Task:
    """Atomically confirm a Finished task with mandatory 1..5 integer star rating (FR-083, DR-095, DR-096)."""
    if (
        requester.role != UserAccount.Role.REQUESTER
        or not requester.is_active
        or requester.account_status != UserAccount.AccountStatus.ACTIVE
    ):
        raise PermissionError("Only active Requester accounts may confirm finished tasks.")

    if satisfaction_rating is None or str(satisfaction_rating).strip() == "":
        raise TaskConfirmationError(
            "invalid_rating",
            INVALID_SATISFACTION_RATING_MESSAGE,
            field_errors={"satisfaction_rating": INVALID_SATISFACTION_RATING_MESSAGE},
        )
    try:
        resolved_rating = int(str(satisfaction_rating).strip())
    except (TypeError, ValueError) as exc:
        raise TaskConfirmationError(
            "invalid_rating",
            INVALID_SATISFACTION_RATING_MESSAGE,
            field_errors={"satisfaction_rating": INVALID_SATISFACTION_RATING_MESSAGE},
        ) from exc
    if resolved_rating < 1 or resolved_rating > 5:
        raise TaskConfirmationError(
            "invalid_rating",
            INVALID_SATISFACTION_RATING_MESSAGE,
            field_errors={"satisfaction_rating": INVALID_SATISFACTION_RATING_MESSAGE},
        )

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

                confirmed_at = timezone.now()
                if task.actual_finish is not None and confirmed_at < task.actual_finish:
                    confirmed_at = task.actual_finish

                previous_status = task.status
                task.satisfaction_rating = resolved_rating
                task.feedback = normalized_feedback
                task.confirmed_at = confirmed_at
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
                        f"({service_request.request_number}) with {resolved_rating}-star rating"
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
                    Unit.objects.select_related("supervisor", "secretary")
                    .filter(unit_id=service_request.unit_id)
                    .first()
                    if service_request.unit_id is not None
                    else None
                )
                recipient: UserAccount | None = None
                if unit is not None:
                    for candidate in (unit.supervisor, unit.secretary):
                        if (
                            candidate is not None
                            and candidate.role == UserAccount.Role.UNIT_STAFF
                            and candidate.is_active
                            and candidate.account_status == UserAccount.AccountStatus.ACTIVE
                        ):
                            recipient = candidate
                            break
                if recipient is not None:
                    Notification.objects.create(
                        message=_format_task_denied_notification_message(
                            request_number=service_request.request_number,
                            task_id=task.task_id,
                            denial_reason=normalized_reason,
                        ),
                        user=recipient,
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
