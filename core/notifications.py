"""IF-010 in-system notification delivery service with retry and audit logging (FR-019, AS-15, DR-056, DR-075, DR-076)."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
import logging
import time

from django.db import DatabaseError
from django.utils import timezone

from core.models import AuditLogEntry, Notification, ServiceRequest, Task, UserAccount
from core.templatetags.ui import format_manila_datetime

logger = logging.getLogger(__name__)

NOTIFICATION_MESSAGE_MAX_LENGTH = 200  # DR-056
NOTIFICATION_MAX_RETRIES = 3  # AS-15, FR-019
NOTIFICATION_RETRY_INTERVAL_SECONDS = 60  # AS-15: 1-minute intervals
NOTIFICATION_RETENTION_DAYS = 365  # AS-12, NFR-016: 1-year read notification retention


@dataclass(frozen=True, slots=True)
class NotificationDeliveryResult:
    """Outcome of an in-system notification delivery attempt with retry metadata."""

    delivered: bool
    notification: Notification | None
    attempts: int
    retries: int
    audit_log_entry: AuditLogEntry | None


def format_task_finished_notification_message(
    *,
    request_number: str,
    task_id: int,
    task_description: str,
    finished_at: datetime | None = None,
) -> str:
    """Format a Finished-task confirmation notification within 200 chars in UTC+08:00 (FR-019, NFR-019)."""
    timestamp_label = f" at {format_manila_datetime(finished_at)}" if finished_at is not None else ""
    prefix = f"{request_number} (Task #{task_id}) Finished{timestamp_label}: "
    suffix = " Please confirm completion and rate service."
    normalized_details = " ".join(task_description.strip().split())
    max_details_len = NOTIFICATION_MESSAGE_MAX_LENGTH - len(prefix) - len(suffix)

    if max_details_len <= 0:
        return f"{request_number} Finished.{suffix}"[:NOTIFICATION_MESSAGE_MAX_LENGTH]

    if not normalized_details:
        return f"{request_number} (Task #{task_id}) Finished{timestamp_label}.{suffix}"[
            :NOTIFICATION_MESSAGE_MAX_LENGTH
        ]

    if len(normalized_details) <= max_details_len:
        return f"{prefix}{normalized_details}{suffix}"

    truncated_details = f"{normalized_details[: max(1, max_details_len - 3)].rstrip()}..."
    return f"{prefix}{truncated_details}{suffix}"[:NOTIFICATION_MESSAGE_MAX_LENGTH]


def deliver_in_system_notification(
    *,
    recipient: UserAccount,
    service_request: ServiceRequest,
    message: str,
    audit_user: UserAccount | None = None,
    failure_status_value: str = "",
    max_retries: int = NOTIFICATION_MAX_RETRIES,
    retry_interval_seconds: int = NOTIFICATION_RETRY_INTERVAL_SECONDS,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> NotificationDeliveryResult:
    """Deliver an in-system Notification, retrying up to 3 times at 1-minute intervals and auditing exhaustion (IF-010, AS-15, FR-019)."""
    bounded_message = message.strip()[:NOTIFICATION_MESSAGE_MAX_LENGTH]
    effective_retries = max(0, max_retries)
    attempts = 0
    retries_performed = 0
    last_error: DatabaseError | None = None

    while True:
        attempts += 1
        try:
            notification = Notification.objects.create(
                message=bounded_message,
                user=recipient,
                request=service_request,
            )
            return NotificationDeliveryResult(
                delivered=True,
                notification=notification,
                attempts=attempts,
                retries=retries_performed,
                audit_log_entry=None,
            )
        except DatabaseError as exc:
            last_error = exc
            logger.warning(
                "In-system notification delivery attempt failed",
                extra={
                    "request_id": service_request.request_id,
                    "recipient_id": recipient.user_id,
                    "attempt": attempts,
                    "max_retries": effective_retries,
                },
            )
            if retries_performed >= effective_retries:
                break
            retries_performed += 1
            sleep_fn(retry_interval_seconds)

    logger.error(
        "In-system notification delivery exhausted all retries",
        extra={
            "request_id": service_request.request_id,
            "recipient_id": recipient.user_id,
            "attempts": attempts,
            "retries": retries_performed,
            "error": str(last_error) if last_error is not None else "",
        },
    )

    status_snapshot = failure_status_value or service_request.status
    audit_entry: AuditLogEntry | None = None
    try:
        audit_entry = AuditLogEntry.objects.create(
            action=AuditLogEntry.Action.STATUS_CHANGE,
            old_value=status_snapshot,
            new_value=status_snapshot,
            reason=(
                f"Notification delivery failed after {retries_performed} retries "
                f"for {service_request.request_number}"
            )[:300],
            user=audit_user or recipient,
            request=service_request,
        )
    except DatabaseError:
        logger.exception(
            "Failed to record notification delivery failure in audit log",
            extra={
                "request_id": service_request.request_id,
                "recipient_id": recipient.user_id,
            },
        )

    return NotificationDeliveryResult(
        delivered=False,
        notification=None,
        attempts=attempts,
        retries=retries_performed,
        audit_log_entry=audit_entry,
    )


def notify_requester_task_finished(
    *,
    task: Task,
    actor: UserAccount | None = None,
    max_retries: int = NOTIFICATION_MAX_RETRIES,
    retry_interval_seconds: int = NOTIFICATION_RETRY_INTERVAL_SECONDS,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> NotificationDeliveryResult:
    """Send a Finished-task confirmation notification to the requester with 3x 1-minute retries (FR-019, BR-008, IF-010, AS-15)."""
    if task.pk is None or task.status != Task.Status.FINISHED:
        raise ValueError(
            "Only a persisted task in Finished status can trigger a requester completion notification."
        )

    service_request = task.request
    requester = service_request.requester
    message = format_task_finished_notification_message(
        request_number=service_request.request_number,
        task_id=task.task_id,
        task_description=task.description,
        finished_at=task.actual_finish,
    )
    return deliver_in_system_notification(
        recipient=requester,
        service_request=service_request,
        message=message,
        audit_user=actor or requester,
        failure_status_value=Task.Status.FINISHED,
        max_retries=max_retries,
        retry_interval_seconds=retry_interval_seconds,
        sleep_fn=sleep_fn,
    )


def prune_expired_read_notifications(
    *,
    now: datetime | None = None,
    retention_days: int = NOTIFICATION_RETENTION_DAYS,
) -> int:
    """Remove read notifications older than 1 year while keeping unread and recent notifications (AS-12, DR-056, DR-057, DR-061, NFR-008)."""
    if retention_days < 1:
        raise ValueError("retention_days must be at least 1.")
    reference_time = now or timezone.now()
    cutoff = reference_time - timedelta(days=retention_days)
    deleted_count, _ = Notification.objects.filter(
        read_at__isnull=False,
        read_at__lt=cutoff,
    ).delete()
    logger.info(
        "Pruned expired read notifications",
        extra={
            "deleted_count": deleted_count,
            "cutoff": cutoff.isoformat(),
            "retention_days": retention_days,
        },
    )
    return deleted_count
