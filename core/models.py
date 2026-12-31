"""Core 11-entity SRS v3.1 data schema for CPU Service Request and Task Monitoring System.

Traceability:
- Immutability & no hard-delete: FR-041, FR-075, BR-29, NFR-016 (all FKs/OneToOne use PROTECT)
- Scope exclusions: CON-04 (no student accounts), CON-05 (no inventory tables),
  CON-11 (no budget/cost/urgency/auto-priority), CON-12 (no weekend overtime),
  CON-15 (no crew trade/employment_type)
- Timezone standardization: NFR-019 (Asia/Manila UTC+08:00 DateTimeFields)
- Data requirements: DR-001..DR-115
"""

from __future__ import annotations

from datetime import datetime
import math
from typing import Any

from django.core.validators import (
    MaxLengthValidator,
    MaxValueValidator,
    MinLengthValidator,
    MinValueValidator,
    RegexValidator,
)
from django.db import models
from django.db.models import F, Q
from django.utils import timezone

# DR-089, DR-105, DR-114, DR-115: Alphabetic personal name validator.
NAME_VALIDATOR = RegexValidator(
    regex=r"^[A-Za-z .-]+$",
    message="Name may only contain letters, spaces, periods, and hyphens.",
)


def _split_full_name(full_name: str) -> tuple[str, str]:
    """Split a display name into (given_name, family_name) when legacy kwargs are supplied."""
    parts = str(full_name or "").strip().split()
    if not parts:
        return "", ""
    if len(parts) == 1:
        return parts[0][:50], parts[0][:50]
    return " ".join(parts[:-1])[:50], parts[-1][:50]


class PlumbingArea(models.TextChoices):
    """Shared plumbing zone classification for buildings and crew members (DR-008, DR-018)."""

    A = "A", "Area A"
    B = "B", "Area B"
    NONE = "None", "None"


class PriorityLevel(models.TextChoices):
    """Layered color-coded SLA priority tiers (DR-097, DR-107, BR-37)."""

    RED = "Red", "Red (1–2 days)"
    ORANGE = "Orange", "Orange (3–5 days)"
    YELLOW = "Yellow", "Yellow (6–10 days)"
    BLUE = "Blue", "Blue (Project)"


PRIORITY_RANK_MAP: dict[str, int] = {
    PriorityLevel.RED: 4,
    PriorityLevel.ORANGE: 3,
    PriorityLevel.YELLOW: 2,
    PriorityLevel.BLUE: 1,
}


class EscalationLevel(models.TextChoices):
    """Administrative escalation tier for review/approval queues (DR-112)."""

    NONE = "None", "None"
    DIRECTOR = "Director", "Director"
    VPA = "VPA", "VPA"


class Office(models.Model):
    """Requesting university office or department (DR-004 to DR-005)."""

    office_id = models.AutoField(primary_key=True)
    name = models.CharField(max_length=100, unique=True)

    class Meta:
        db_table = "office"

    def __str__(self) -> str:
        return self.name


class Building(models.Model):
    """Campus building with optional plumbing maintenance area (DR-006 to DR-008)."""

    building_id = models.AutoField(primary_key=True)
    name = models.CharField(max_length=80, unique=True)
    plumbing_area = models.CharField(
        max_length=4,
        choices=PlumbingArea.choices,
        default=PlumbingArea.NONE,
    )

    class Meta:
        db_table = "building"

    def __str__(self) -> str:
        return self.name


class UserAccount(models.Model):
    """System user account for Requester, Unit staff, Unit Director, or VPA (DR-089..DR-091, DR-104..DR-105)."""

    class Role(models.TextChoices):
        """Authorized SRS v3.1 system roles excluding student/auditor accounts (DR-091, CON-04)."""

        REQUESTER = "Requester", "Requester"
        UNIT_STAFF = "Unit Secretary or Supervisor", "Unit Secretary or Supervisor"
        UNIT_DIRECTOR = "Unit Director", "Unit Director"
        VPA = "VPA", "VPA"

    class AccountStatus(models.TextChoices):
        """Account onboarding and approval lifecycle (DR-013)."""

        PENDING = "Pending", "Pending"
        ACTIVE = "Active", "Active"
        REJECTED = "Rejected", "Rejected"

    user_id = models.AutoField(primary_key=True)
    login_id = models.CharField(max_length=20, unique=True)  # DR-090: Employee ID
    given_name = models.CharField(max_length=50, validators=[NAME_VALIDATOR])  # DR-089
    family_name = models.CharField(max_length=50, validators=[NAME_VALIDATOR])  # DR-105
    passcode_hash = models.CharField(max_length=255)  # DR-104, NFR-014: salted hash only
    role = models.CharField(max_length=32, choices=Role.choices)  # DR-091
    affiliation = models.CharField(max_length=100, blank=True, default="")
    account_status = models.CharField(
        max_length=16,
        choices=AccountStatus.choices,
        default=AccountStatus.PENDING,
    )
    rejection_reason = models.CharField(max_length=300, blank=True, default="")  # DR-083
    is_active = models.BooleanField(default=True)
    privacy_consent_at = models.DateTimeField(null=True, blank=True)  # RA 10173 consent timestamp
    unit = models.ForeignKey(
        "Unit",
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="staff_members",
    )
    office = models.ForeignKey(
        Office,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="requesters",
    )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        if "full_name" in kwargs:
            raw_full_name = kwargs.pop("full_name")
            if "given_name" not in kwargs and "family_name" not in kwargs:
                given, family = _split_full_name(raw_full_name)
                kwargs["given_name"] = given
                kwargs["family_name"] = family
        super().__init__(*args, **kwargs)

    @property
    def full_name(self) -> str:
        """Combined display name derived from split given_name and family_name columns."""
        return f"{self.given_name} {self.family_name}".strip()

    @full_name.setter
    def full_name(self, value: str) -> None:
        self.given_name, self.family_name = _split_full_name(value)

    class Meta:
        db_table = "user_account"

    def __str__(self) -> str:
        return f"{self.login_id} ({self.full_name})"


class Unit(models.Model):
    """Registered university service unit under VPA governance (DR-001, DR-002, DR-078..DR-080, DR-106, CON-03)."""

    class SupervisionGroup(models.TextChoices):
        """Operational supervision scope separating V1 FMS from Other Units (DR-106, CON-03)."""

        UNDER_DIRECTOR = "Under Director", "Under Director"
        OTHER_UNITS = "Other Units", "Other Units"

    unit_id = models.AutoField(primary_key=True)
    name = models.CharField(max_length=80, unique=True)
    supervision_group = models.CharField(
        max_length=20,
        choices=SupervisionGroup.choices,
        default=SupervisionGroup.UNDER_DIRECTOR,
    )
    request_form_details = models.TextField(
        validators=[MaxLengthValidator(2000)],
    )
    is_active = models.BooleanField(default=True)  # FR-049: soft deactivation only
    supervisor = models.ForeignKey(
        UserAccount,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="supervised_units",
    )
    secretary = models.ForeignKey(
        UserAccount,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="secretary_units",
    )

    class Meta:
        db_table = "unit"

    def __str__(self) -> str:
        return self.name


class CrewMember(models.Model):
    """Maintenance crew personnel assigned to a unit (DR-014, DR-017, DR-058, DR-077, DR-103, DR-114, DR-115)."""

    class Status(models.TextChoices):
        """Real-time crew availability status (DR-103, FR-065)."""

        AVAILABLE = "Available", "Available"
        OCCUPIED = "Occupied", "Occupied"
        ON_LEAVE = "On Leave", "On Leave"

    crew_id = models.AutoField(primary_key=True)
    given_name = models.CharField(max_length=50, validators=[NAME_VALIDATOR])  # DR-114
    family_name = models.CharField(max_length=50, validators=[NAME_VALIDATOR])  # DR-115
    maintenance_level = models.PositiveSmallIntegerField(
        validators=[MinValueValidator(1), MaxValueValidator(4)],
    )
    plumbing_area = models.CharField(
        max_length=4,
        choices=PlumbingArea.choices,
        default=PlumbingArea.NONE,
    )
    status = models.CharField(
        max_length=16,
        choices=Status.choices,
        default=Status.AVAILABLE,
    )
    unit = models.ForeignKey(
        Unit,
        on_delete=models.PROTECT,
        related_name="crew_members",
    )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        if "full_name" in kwargs:
            raw_full_name = kwargs.pop("full_name")
            if "given_name" not in kwargs and "family_name" not in kwargs:
                given, family = _split_full_name(raw_full_name)
                kwargs["given_name"] = given
                kwargs["family_name"] = family
        super().__init__(*args, **kwargs)

    @property
    def full_name(self) -> str:
        """Combined display name derived from split given_name and family_name columns."""
        return f"{self.given_name} {self.family_name}".strip()

    @full_name.setter
    def full_name(self, value: str) -> None:
        self.given_name, self.family_name = _split_full_name(value)

    class Meta:
        db_table = "crew_member"
        constraints = [
            models.CheckConstraint(
                condition=Q(maintenance_level__gte=1, maintenance_level__lte=4),
                name="crew_maintenance_level_range",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.full_name} (L{self.maintenance_level})"


SERVICE_REQUEST_DELETION_FORBIDDEN_MESSAGE = "Service requests cannot be deleted."


class ServiceRequestDeletionError(PermissionError):
    """Raised whenever application code attempts to delete a ServiceRequest (FR-041, BR-29)."""


class ServiceRequestQuerySet(models.QuerySet["ServiceRequest"]):
    """Prevent bulk ORM deletion of ServiceRequest records (FR-041, BR-29)."""

    def delete(self) -> tuple[int, dict[str, int]]:
        raise ServiceRequestDeletionError(SERVICE_REQUEST_DELETION_FORBIDDEN_MESSAGE)


class ServiceRequest(models.Model):
    """Submitted service request for campus maintenance/project triage (DR-019..DR-031, DR-092..DR-094, DR-106..DR-113)."""

    class JobType(models.TextChoices):
        """Optional intake hint for job type (FR-058, FR-043)."""

        CARPENTRY = "Carpentry", "Carpentry"
        PLUMBING = "Plumbing", "Plumbing"
        REPAINTING = "Repainting", "Repainting"
        OFFICE_RENOVATION = "Office Renovation", "Office Renovation"

    class WorkCategory(models.TextChoices):
        """Optional intake hint for work category (FR-058, FR-043)."""

        REPLACEMENT = "Replacement", "Replacement"
        REPAIR = "Repair", "Repair"
        INSTALLATION = "Installation", "Installation"
        INSPECTION = "Inspection", "Inspection"
        ASSESSMENT = "Assessment", "Assessment"
        OTHERS = "Others", "Others"

    class Category(models.TextChoices):
        """Standardized 17-category Phase 3 Director triage taxonomy (DR-092, DR-106)."""

        ELECTRICAL = "Electrical", "Electrical"
        MECHANICAL = "Mechanical", "Mechanical"
        STRUCTURAL = "Structural", "Structural"
        CIVIL_WORKS = "Civil Works", "Civil Works"
        PLUMBING_SANITARY = "Plumbing/Sanitary", "Plumbing/Sanitary"
        INTERIORS_FURNITURES = "Interiors/Furnitures", "Interiors/Furnitures"
        EXTERIORS_ENVELOPE = "Exteriors/Envelope", "Exteriors/Envelope"
        AUXILIARY_NETWORK = "Auxiliary/Network", "Auxiliary/Network"
        MULTIMEDIA_DEVICES = "Multimedia Devices", "Multimedia Devices"
        DESIGN_PLANNING = "Design/Planning", "Design/Planning"
        SECURITY_SAFETY = "Security/Safety", "Security/Safety"
        CHEMICAL_POLLUTION = "Chemical/Pollution", "Chemical/Pollution"
        LEGAL_REGULATORY = "Legal/Regulatory", "Legal/Regulatory"
        MIXED_ISSUES = "Mixed Issues", "Mixed Issues"
        HOUSEKEEPING = "Housekeeping", "Housekeeping"
        LANDSCAPING_GROUNDS = "Landscaping/Grounds", "Landscaping/Grounds"
        HAULING_DISPOSAL = "Hauling/Disposal", "Hauling/Disposal"

    class RequestType(models.TextChoices):
        """Phase 3 request classification (DR-107)."""

        MAINTENANCE_OPERATIONS = "Maintenance/Operations", "Maintenance/Operations"
        PROJECT = "Project", "Project"

    class Source(models.TextChoices):
        """Channel through which the request was lodged."""

        WEB = "Web", "Web"
        PHONE = "Phone", "Phone"

    class Status(models.TextChoices):
        """Request intake, triage, approval, and disposition lifecycle (DR-093, BR-26)."""

        SUBMITTED = "Submitted", "Submitted"
        ROUTED = "Routed", "Routed"
        FOR_APPROVAL = "For Approval", "For Approval"
        PROCESSED = "Processed", "Processed"
        DECLINED = "Declined", "Declined"

    request_id = models.AutoField(primary_key=True)
    request_number = models.CharField(max_length=13, unique=True)  # DR-020: SR-YYYY-NNNNN
    job_type = models.CharField(max_length=24, choices=JobType.choices, blank=True, default="")
    work_category = models.CharField(max_length=16, choices=WorkCategory.choices, blank=True, default="")
    other_category_text = models.CharField(max_length=100, blank=True, default="")
    details = models.TextField(
        validators=[MinLengthValidator(10), MaxLengthValidator(1000)],
    )
    room_number = models.CharField(max_length=20)
    source = models.CharField(
        max_length=8,
        choices=Source.choices,
        default=Source.WEB,
    )
    is_emergency = models.BooleanField(default=False)
    caller_name = models.CharField(max_length=100, blank=True, default="")
    caller_department = models.CharField(max_length=100, blank=True, default="")
    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.SUBMITTED,
    )  # DR-093
    submitted_at = models.DateTimeField(default=timezone.now)  # DR-094
    decline_reason = models.CharField(max_length=500, blank=True, default="")

    # Phase 3 Director triage & SLA fields (DR-092, DR-106..DR-113)
    request_type = models.CharField(
        max_length=32,
        choices=RequestType.choices,
        blank=True,
        default="",
    )
    triage_category = models.CharField(
        max_length=32,
        choices=Category.choices,
        blank=True,
        default="",
    )
    triage_priority = models.CharField(
        max_length=16,
        choices=PriorityLevel.choices,
        blank=True,
        default="",
    )
    routed_by = models.ForeignKey(
        UserAccount,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="routed_service_requests",
    )
    triaged_at = models.DateTimeField(null=True, blank=True)  # DR-109
    target_completion_at = models.DateTimeField(null=True, blank=True)  # DR-110
    other_unit_contact = models.CharField(max_length=100, blank=True, default="")  # DR-108 / FR-077
    escalation_level = models.CharField(
        max_length=16,
        choices=EscalationLevel.choices,
        default=EscalationLevel.NONE,
    )  # DR-112
    escalation_reason = models.CharField(max_length=500, blank=True, default="")  # DR-111
    vpa_override_reason = models.CharField(max_length=500, blank=True, default="")  # DR-113

    requester = models.ForeignKey(
        UserAccount,
        on_delete=models.PROTECT,
        related_name="service_requests",
    )
    office = models.ForeignKey(
        Office,
        on_delete=models.PROTECT,
        related_name="service_requests",
    )
    building = models.ForeignKey(
        Building,
        on_delete=models.PROTECT,
        related_name="service_requests",
    )
    unit = models.ForeignKey(
        Unit,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="service_requests",
    )

    objects = ServiceRequestQuerySet.as_manager()

    @property
    def routed_at(self):
        """Alias for triaged_at matching SRS v3.1 Data Dictionary wording."""
        return self.triaged_at

    @property
    def in_charge_name(self) -> str:
        """Resolve the responsible unit's point-of-contact name (directory supervisor or manual entry)."""
        if self.other_unit_contact:
            return self.other_unit_contact
        if self.unit_id and self.unit is not None and self.unit.supervisor_id:
            return self.unit.supervisor.full_name
        return ""

    def delete(
        self,
        using: str | None = None,
        keep_parents: bool = False,
    ) -> tuple[int, dict[str, int]]:
        """Block deletion of ServiceRequest records at the ORM layer (FR-041, BR-29)."""
        raise ServiceRequestDeletionError(SERVICE_REQUEST_DELETION_FORBIDDEN_MESSAGE)

    class Meta:
        db_table = "service_request"
        indexes = [
            models.Index(
                fields=["unit", "status", "-submitted_at"],
                name="idx_sr_unit_status_sub",
            ),  # NFR-012
            models.Index(
                fields=["status", "-triaged_at"],
                name="idx_sr_status_triaged",
            ),  # NFR-012
            models.Index(
                fields=["requester", "-submitted_at"],
                name="idx_sr_requester_submitted",
            ),  # NFR-012
        ]

    def __str__(self) -> str:
        return self.request_number


class RequestPhoto(models.Model):
    """Uploaded supporting photo metadata for a service request (FR-016, DR-035..DR-037, DR-069)."""

    class FileType(models.TextChoices):
        """Allowed image file formats (DR-036)."""

        JPG = "JPG", "JPG"
        PNG = "PNG", "PNG"

    photo_id = models.AutoField(primary_key=True)
    file_type = models.CharField(max_length=4, choices=FileType.choices)
    file_size_kb = models.PositiveIntegerField(
        validators=[MinValueValidator(1), MaxValueValidator(5120)],
    )
    image_url = models.URLField(max_length=500, blank=True, default="")
    uploaded_at = models.DateTimeField(default=timezone.now)
    request = models.ForeignKey(
        ServiceRequest,
        on_delete=models.PROTECT,
        related_name="photos",
    )

    class Meta:
        db_table = "request_photo"
        constraints = [
            models.CheckConstraint(
                condition=Q(file_size_kb__gte=1, file_size_kb__lte=5120),
                name="request_photo_size_kb_range",
            ),
        ]

    def __str__(self) -> str:
        return f"Photo {self.photo_id} for {self.request_id}"


class Task(models.Model):
    """Scheduled maintenance task created for an accepted service request (DR-032..DR-048, DR-095..DR-101, DR-111..DR-113)."""

    PriorityLevel = PriorityLevel
    EscalationLevel = EscalationLevel

    class Status(models.TextChoices):
        """Task execution and confirmation workflow states."""

        PENDING = "Pending", "Pending"
        AWAITING_APPROVAL = "Awaiting Approval", "Awaiting Approval"
        IN_PROGRESS = "In Progress", "In Progress"
        FINISHED = "Finished", "Finished"
        CONFIRMED = "Confirmed", "Confirmed"
        DISCARDED = "Discarded", "Discarded"

    task_id = models.AutoField(primary_key=True)
    description = models.TextField(
        validators=[MinLengthValidator(1), MaxLengthValidator(1000)],
    )
    priority_level = models.CharField(
        max_length=16,
        choices=PriorityLevel.choices,
        default=PriorityLevel.YELLOW,
    )  # DR-097
    priority_rank = models.PositiveSmallIntegerField(default=2)  # 4=Red, 3=Orange, 2=Yellow, 1=Blue
    planned_start = models.DateTimeField()  # DR-098
    planned_end = models.DateTimeField()  # DR-099
    actual_start = models.DateTimeField(null=True, blank=True)  # DR-100
    actual_finish = models.DateTimeField(null=True, blank=True)  # DR-101
    actual_duration_days = models.DecimalField(
        max_digits=7,
        decimal_places=2,
        null=True,
        blank=True,
    )  # FR-081
    delay_days = models.IntegerField(null=True, blank=True)  # FR-081
    status = models.CharField(
        max_length=24,
        choices=Status.choices,
        default=Status.PENDING,
    )
    escalation_level = models.CharField(
        max_length=16,
        choices=EscalationLevel.choices,
        default=EscalationLevel.NONE,
    )  # DR-112
    escalation_reason = models.CharField(max_length=500, blank=True, default="")  # DR-111
    vpa_override_reason = models.CharField(max_length=500, blank=True, default="")  # DR-113
    satisfaction_rating = models.PositiveSmallIntegerField(
        null=True,
        blank=True,
        validators=[MinValueValidator(1), MaxValueValidator(5)],
    )  # DR-095, FR-083: mandatory 1..5 integer star rating at confirmation, NO default
    feedback = models.CharField(max_length=500, blank=True, default="")
    confirmed_at = models.DateTimeField(null=True, blank=True)  # DR-096
    denial_reason = models.CharField(max_length=500, blank=True, default="")
    request = models.OneToOneField(
        ServiceRequest,
        on_delete=models.PROTECT,
        related_name="task",
    )  # BR-36: strict 1:1 request-to-task relationship

    def save(self, *args: Any, **kwargs: Any) -> None:
        self.priority_rank = PRIORITY_RANK_MAP.get(self.priority_level, 2)
        update_fields = kwargs.get("update_fields")
        if update_fields is not None:
            fields_set = set(update_fields)
            if "priority_level" in fields_set and "priority_rank" not in fields_set:
                fields_set.add("priority_rank")
                kwargs["update_fields"] = list(fields_set)
        super().save(*args, **kwargs)

    class Meta:
        db_table = "task"
        constraints = [
            models.CheckConstraint(
                condition=Q(priority_rank__gte=1, priority_rank__lte=4),
                name="task_priority_rank_range",
            ),
            models.CheckConstraint(
                condition=Q(planned_end__gte=F("planned_start")),
                name="task_planned_end_after_start",
            ),
            models.CheckConstraint(
                condition=(
                    Q(satisfaction_rating__isnull=True)
                    | Q(satisfaction_rating__gte=1, satisfaction_rating__lte=5)
                ),
                name="task_satisfaction_rating_range",
            ),
        ]
        indexes = [
            models.Index(
                fields=["status", "-priority_rank", "planned_start"],
                name="idx_task_status_prio_start",
            ),  # NFR-012, FR-073
        ]

    def __str__(self) -> str:
        return f"Task {self.task_id} ({self.priority_level})"

    def get_live_delay_days(self, *, now: datetime | None = None) -> int | None:
        """Return recorded delay_days when closed, or live max(0, now - targetCompletion) while open (FR-081)."""
        if (
            self.status in (self.Status.FINISHED, self.Status.CONFIRMED, self.Status.DISCARDED)
            and self.delay_days is not None
        ):
            return self.delay_days
        if self.request_id is not None and self.request.target_completion_at is not None:
            end_ref = self.actual_finish or (now or timezone.now())
            delta_seconds = (end_ref - self.request.target_completion_at).total_seconds()
            return max(0, math.ceil(delta_seconds / 86400.0)) if delta_seconds > 0 else 0
        return self.delay_days

    @property
    def live_delay_days(self) -> int | None:
        """Template-friendly live or recorded delay_days property (FR-081)."""
        return self.get_live_delay_days()


class TaskAssignment(models.Model):
    """Assignment and release record linking a task to a crew member (DR-049..DR-050, DR-059, DR-071..DR-072, DR-088)."""

    assignment_id = models.AutoField(primary_key=True)
    assigned_at = models.DateTimeField(default=timezone.now)
    released_at = models.DateTimeField(null=True, blank=True)
    release_reason = models.CharField(max_length=300, blank=True, default="")
    task = models.ForeignKey(
        Task,
        on_delete=models.PROTECT,
        related_name="assignments",
    )
    crew = models.ForeignKey(
        CrewMember,
        on_delete=models.PROTECT,
        related_name="assignments",
    )

    class Meta:
        db_table = "task_assignment"

    def __str__(self) -> str:
        return f"Assignment {self.assignment_id}: Task {self.task_id} -> Crew {self.crew_id}"


class AuditLogEntry(models.Model):
    """Immutable audit trail entry for state transitions and security events (DR-102, FR-041, FR-075, BR-29)."""

    class Action(models.TextChoices):
        """Expanded SRS v3.1 audited operational and security event types (DR-102)."""

        STATUS_CHANGE = "Status change", "Status change"
        TRIAGE_ROUTING = "Triage routing", "Triage routing"
        MANUAL_ESCALATION = "Manual escalation", "Manual escalation"
        CREW_ASSIGNMENT = "Crew assignment", "Crew assignment"
        CREW_PULL_OUT = "Crew pull-out", "Crew pull-out"
        DATE_CHANGE = "Date change", "Date change"
        PRIORITY_OVERRIDE = "Priority override", "Priority override"
        TASK_EDIT = "Task edit", "Task edit"
        DIRECTOR_DECISION = "Director decision", "Director decision"
        VPA_DECISION = "VPA decision", "VPA decision"
        VPA_OVERRIDE = "VPA override", "VPA override"
        UNIT_MANAGEMENT = "Unit management", "Unit management"
        DENIED_ACCESS = "Denied access", "Denied access"
        DENIED_DELETION = "Denied deletion", "Denied deletion"

    log_id = models.AutoField(primary_key=True)
    action = models.CharField(max_length=32, choices=Action.choices)
    old_value = models.CharField(max_length=500, blank=True, default="")
    new_value = models.CharField(max_length=500)
    reason = models.CharField(max_length=300, blank=True, default="")
    logged_at = models.DateTimeField(default=timezone.now)
    user = models.ForeignKey(
        UserAccount,
        on_delete=models.PROTECT,
        related_name="audit_logs",
    )
    request = models.ForeignKey(
        ServiceRequest,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="audit_logs",
    )

    class Meta:
        db_table = "audit_log_entry"

    def __str__(self) -> str:
        return f"AuditLog {self.log_id}: {self.action}"


class Notification(models.Model):
    """In-app notification tied to a service request and recipient user (DR-056..DR-057, DR-061, DR-075..DR-076, AS-12)."""

    notification_id = models.AutoField(primary_key=True)
    message = models.CharField(max_length=200)
    created_at = models.DateTimeField(default=timezone.now)
    read_at = models.DateTimeField(null=True, blank=True)
    user = models.ForeignKey(
        UserAccount,
        on_delete=models.PROTECT,
        related_name="notifications",
    )
    request = models.ForeignKey(
        ServiceRequest,
        on_delete=models.PROTECT,
        related_name="notifications",
    )

    class Meta:
        db_table = "notification"

    def __str__(self) -> str:
        return f"Notification {self.notification_id} for User {self.user_id}"
