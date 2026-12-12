"""Core 11-entity SRS data schema for CPU Service Request and Task Monitoring System.

Traceability:
- Immutability & no hard-delete: FR-041, BR-17, DR-009 (all FKs/OneToOne use PROTECT)
- Scope exclusions: CON-04 (no student accounts), CON-05 (no inventory tables),
  CON-06 (no QR feedback tables), AS-07 (no external auditor roles)
- Data requirements: DR-001 through DR-088
"""

from decimal import Decimal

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

# DR-010, DR-015: Alphabetic full_name validator (letters, spaces, periods, hyphens).
NAME_VALIDATOR = RegexValidator(
    regex=r"^[A-Za-z .-]+$",
    message="Full name may only contain letters, spaces, periods, and hyphens.",
)


class PlumbingArea(models.TextChoices):
    """Shared plumbing zone classification for buildings and crew members (DR-008, DR-018)."""

    A = "A", "Area A"
    B = "B", "Area B"
    NONE = "None", "None"


class Office(models.Model):
    """Requesting university office or department (DR-004 to DR-005)."""

    office_id = models.AutoField(primary_key=True)  # DR-004
    name = models.CharField(max_length=100, unique=True)  # DR-005

    class Meta:
        db_table = "office"

    def __str__(self) -> str:
        return self.name


class Building(models.Model):
    """Campus building with optional plumbing maintenance area (DR-006 to DR-008)."""

    building_id = models.AutoField(primary_key=True)  # DR-006
    name = models.CharField(max_length=80, unique=True)  # DR-007
    plumbing_area = models.CharField(
        max_length=4,
        choices=PlumbingArea.choices,
        default=PlumbingArea.NONE,
    )  # DR-008

    class Meta:
        db_table = "building"

    def __str__(self) -> str:
        return self.name


class UserAccount(models.Model):
    """System user account for Requester, Unit staff, or VPA (DR-009 to DR-013, DR-062 to DR-063, DR-081 to DR-083, NFR-008)."""

    class Role(models.TextChoices):
        """Authorized system roles excluding student/auditor accounts (CON-04, AS-07)."""

        REQUESTER = "Requester", "Requester"
        UNIT_STAFF = "Unit Secretary or Supervisor", "Unit Secretary or Supervisor"
        VPA = "VPA", "VPA"

    class AccountStatus(models.TextChoices):
        """Account onboarding and approval lifecycle (DR-013)."""

        PENDING = "Pending", "Pending"
        ACTIVE = "Active", "Active"
        REJECTED = "Rejected", "Rejected"

    user_id = models.AutoField(primary_key=True)  # DR-009
    login_id = models.CharField(max_length=20, unique=True)  # DR-010
    full_name = models.CharField(max_length=100, validators=[NAME_VALIDATOR])  # DR-010
    passcode_hash = models.CharField(max_length=255)  # NFR-005: salted cryptographic hash only
    role = models.CharField(max_length=32, choices=Role.choices)  # DR-011
    affiliation = models.CharField(max_length=100, blank=True, default="")  # DR-012
    account_status = models.CharField(
        max_length=16,
        choices=AccountStatus.choices,
        default=AccountStatus.PENDING,
    )  # DR-013
    rejection_reason = models.CharField(max_length=300, blank=True, default="")  # DR-062
    is_active = models.BooleanField(default=True)  # DR-009, FR-041, BR-17: soft deactivation only
    privacy_consent_at = models.DateTimeField(null=True, blank=True)  # DR-063: RA 10173 consent timestamp
    unit = models.ForeignKey(
        "Unit",
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="staff_members",
    )  # DR-081, DR-082
    office = models.ForeignKey(
        Office,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="requesters",
    )  # DR-083

    class Meta:
        db_table = "user_account"

    def __str__(self) -> str:
        return f"{self.login_id} ({self.full_name})"


class Unit(models.Model):
    """Facilities management / maintenance unit under the VPA (DR-001 to DR-003, DR-078 to DR-080, CON-03)."""

    unit_id = models.AutoField(primary_key=True)  # DR-001
    name = models.CharField(max_length=80, unique=True)  # DR-002
    budget_limit = models.DecimalField(
        max_digits=10,
        decimal_places=2,
        default=Decimal("100000.00"),
        validators=[MinValueValidator(Decimal("0.00"))],
    )  # DR-003, CON-03
    request_form_details = models.TextField(
        validators=[MaxLengthValidator(2000)],
    )  # DR-078
    supervisor = models.ForeignKey(
        UserAccount,
        on_delete=models.PROTECT,
        related_name="supervised_units",
    )  # DR-079
    secretary = models.ForeignKey(
        UserAccount,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="secretary_units",
    )  # DR-080

    class Meta:
        db_table = "unit"
        constraints = [
            models.CheckConstraint(
                condition=Q(budget_limit__gte=Decimal("0.00")),
                name="unit_budget_limit_non_negative",
            ),
        ]

    def __str__(self) -> str:
        return self.name


class CrewMember(models.Model):
    """Maintenance crew personnel assigned to a unit (DR-014 to DR-018, DR-058, DR-064, DR-077)."""

    class Trade(models.TextChoices):
        """Crew trade specialization (DR-016)."""

        PLUMBING = "Plumbing", "Plumbing"
        CARPENTRY = "Carpentry", "Carpentry"
        GENERAL = "General", "General"

    class EmploymentType(models.TextChoices):
        """Crew employment classification (DR-064)."""

        REGULAR = "Regular", "Regular"
        CONTRACTOR = "Contractor", "Contractor"
        PROJECT_EMPLOYEE = "Project Employee", "Project Employee"

    class Status(models.TextChoices):
        """Real-time crew availability status (DR-058)."""

        AVAILABLE = "Available", "Available"
        OCCUPIED = "Occupied", "Occupied"
        UNAVAILABLE = "Unavailable", "Unavailable"

    crew_id = models.AutoField(primary_key=True)  # DR-014
    full_name = models.CharField(max_length=100, validators=[NAME_VALIDATOR])  # DR-015
    trade = models.CharField(max_length=16, choices=Trade.choices)  # DR-016
    maintenance_level = models.PositiveSmallIntegerField(
        validators=[MinValueValidator(1), MaxValueValidator(4)],
    )  # DR-017: level 1..4
    employment_type = models.CharField(
        max_length=20,
        choices=EmploymentType.choices,
        default=EmploymentType.REGULAR,
    )  # DR-064
    plumbing_area = models.CharField(
        max_length=4,
        choices=PlumbingArea.choices,
        default=PlumbingArea.NONE,
    )  # DR-018
    status = models.CharField(
        max_length=16,
        choices=Status.choices,
        default=Status.AVAILABLE,
    )  # DR-058
    unit = models.ForeignKey(
        Unit,
        on_delete=models.PROTECT,
        related_name="crew_members",
    )  # DR-077

    class Meta:
        db_table = "crew_member"
        constraints = [
            models.CheckConstraint(
                condition=Q(maintenance_level__gte=1, maintenance_level__lte=4),
                name="crew_maintenance_level_range",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.full_name} ({self.trade})"


SERVICE_REQUEST_DELETION_FORBIDDEN_MESSAGE = "Service requests cannot be deleted."


class ServiceRequestDeletionError(PermissionError):
    """Raised whenever application code attempts to delete a ServiceRequest (FR-041, BR-017)."""


class ServiceRequestQuerySet(models.QuerySet["ServiceRequest"]):
    """Prevent bulk ORM deletion of ServiceRequest records (FR-041, BR-017)."""

    def delete(self) -> tuple[int, dict[str, int]]:
        raise ServiceRequestDeletionError(SERVICE_REQUEST_DELETION_FORBIDDEN_MESSAGE)


class ServiceRequest(models.Model):
    """Submitted service request for facility maintenance (DR-019 to DR-031, DR-065 to DR-068, DR-084)."""

    class JobType(models.TextChoices):
        """Supported maintenance job categories (DR-021)."""

        CARPENTRY = "Carpentry", "Carpentry"
        PLUMBING = "Plumbing", "Plumbing"
        REPAINTING = "Repainting", "Repainting"
        OFFICE_RENOVATION = "Office Renovation", "Office Renovation"

    class WorkCategory(models.TextChoices):
        """Nature of requested work (DR-022)."""

        REPLACEMENT = "Replacement", "Replacement"
        REPAIR = "Repair", "Repair"
        INSTALLATION = "Installation", "Installation"
        INSPECTION = "Inspection", "Inspection"
        ASSESSMENT = "Assessment", "Assessment"
        OTHERS = "Others", "Others"

    class Source(models.TextChoices):
        """Channel through which the request was lodged (DR-025)."""

        WEB = "Web", "Web"
        PHONE = "Phone", "Phone"

    class Status(models.TextChoices):
        """Request intake and approval status (DR-027)."""

        SUBMITTED = "Submitted", "Submitted"
        FOR_VPA_APPROVAL = "For VPA Approval", "For VPA Approval"
        PROCESSED = "Processed", "Processed"
        DECLINED = "Declined", "Declined"

    request_id = models.AutoField(primary_key=True)  # DR-019
    request_number = models.CharField(max_length=13, unique=True)  # DR-020: SR-YYYY-NNNNN
    job_type = models.CharField(max_length=24, choices=JobType.choices)  # DR-021
    work_category = models.CharField(max_length=16, choices=WorkCategory.choices)  # DR-022
    other_category_text = models.CharField(max_length=100, blank=True, default="")  # DR-023
    details = models.TextField(
        validators=[MinLengthValidator(10), MaxLengthValidator(1000)],
    )  # DR-024
    room_number = models.CharField(max_length=20)  # DR-065
    source = models.CharField(
        max_length=8,
        choices=Source.choices,
        default=Source.WEB,
    )  # DR-025
    is_emergency = models.BooleanField(default=False)  # DR-026
    caller_name = models.CharField(max_length=100, blank=True, default="")  # DR-066
    caller_department = models.CharField(max_length=100, blank=True, default="")  # DR-067
    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.SUBMITTED,
    )  # DR-027
    submitted_at = models.DateTimeField(default=timezone.now)  # DR-028
    decline_reason = models.CharField(max_length=500, blank=True, default="")  # DR-068
    requester = models.ForeignKey(
        UserAccount,
        on_delete=models.PROTECT,
        related_name="service_requests",
    )  # DR-029
    office = models.ForeignKey(
        Office,
        on_delete=models.PROTECT,
        related_name="service_requests",
    )  # DR-030
    building = models.ForeignKey(
        Building,
        on_delete=models.PROTECT,
        related_name="service_requests",
    )  # DR-031
    unit = models.ForeignKey(
        Unit,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="service_requests",
    )  # DR-084 / FR-017: nullable when held pending VPA unit routing

    objects = ServiceRequestQuerySet.as_manager()

    def delete(
        self,
        using: str | None = None,
        keep_parents: bool = False,
    ) -> tuple[int, dict[str, int]]:
        """Block deletion of ServiceRequest records at the ORM layer (FR-041, BR-017)."""
        raise ServiceRequestDeletionError(SERVICE_REQUEST_DELETION_FORBIDDEN_MESSAGE)

    class Meta:
        db_table = "service_request"
        indexes = [
            models.Index(fields=["unit", "status"], name="idx_sr_unit_status"),  # NFR-001
            models.Index(
                fields=["unit", "submitted_at", "request_number"],
                name="idx_sr_unit_submitted_num",
            ),  # NFR-001, FR-023, FR-007
            models.Index(fields=["requester", "submitted_at"], name="idx_sr_requester_submitted"),  # NFR-001
        ]

    def __str__(self) -> str:
        return self.request_number


class RequestPhoto(models.Model):
    """Uploaded supporting photo metadata for a service request (DR-035 to DR-037, DR-069)."""

    class FileType(models.TextChoices):
        """Allowed image file formats (DR-036)."""

        JPG = "JPG", "JPG"
        PNG = "PNG", "PNG"

    photo_id = models.AutoField(primary_key=True)  # DR-035
    file_type = models.CharField(max_length=4, choices=FileType.choices)  # DR-036
    file_size_kb = models.PositiveIntegerField(
        validators=[MinValueValidator(1), MaxValueValidator(5120)],
    )  # DR-037: 1..5120 KB
    image_url = models.URLField(max_length=500, blank=True, default="")  # DR-069: Cloudinary URL
    request = models.ForeignKey(
        ServiceRequest,
        on_delete=models.PROTECT,
        related_name="photos",
    )  # DR-035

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
    """Scheduled maintenance task created for an accepted service request (DR-032 to DR-034, DR-038 to DR-048, DR-070, DR-085 to DR-087, AS-11)."""

    class Urgency(models.TextChoices):
        """Task urgency classification (DR-033)."""

        URGENT = "Urgent", "Urgent"
        NOT_URGENT = "Not urgent", "Not urgent"

    class CostClass(models.TextChoices):
        """Cost significance classification against unit budget (DR-034)."""

        SIGNIFICANT = "Significant", "Significant"
        AFFORDABLE = "Affordable", "Affordable"

    class Status(models.TextChoices):
        """Task execution and confirmation workflow states (DR-044)."""

        PENDING = "Pending", "Pending"
        AWAITING_APPROVAL = "Awaiting Approval", "Awaiting Approval"
        IN_PROGRESS = "In Progress", "In Progress"
        FINISHED = "Finished", "Finished"
        CONFIRMED = "Confirmed", "Confirmed"
        DISCARDED = "Discarded", "Discarded"

    class OvertimeStatus(models.TextChoices):
        """Overtime authorization state with VPA (DR-045)."""

        NOT_NEEDED = "Not needed", "Not needed"
        AWAITING_VPA = "Awaiting VPA", "Awaiting VPA"
        APPROVED = "Approved", "Approved"
        DECLINED = "Declined", "Declined"

    class SatisfactionRating(models.TextChoices):
        """Requester satisfaction rating on task confirmation (DR-046, AS-11)."""

        POOR = "Poor", "Poor"
        FAIR = "Fair", "Fair"
        SATISFACTORY = "Satisfactory", "Satisfactory"
        GOOD = "Good", "Good"
        EXCELLENT = "Excellent", "Excellent"

    task_id = models.AutoField(primary_key=True)  # DR-032
    description = models.TextField(
        validators=[MinLengthValidator(1), MaxLengthValidator(1000)],
    )  # DR-038
    urgency = models.CharField(max_length=16, choices=Urgency.choices)  # DR-033
    cost_class = models.CharField(max_length=16, choices=CostClass.choices)  # DR-034
    priority_level = models.PositiveSmallIntegerField(
        validators=[MinValueValidator(1), MaxValueValidator(4)],
    )  # DR-039: level 1..4
    estimated_total_cost = models.DecimalField(
        max_digits=10,
        decimal_places=2,
        validators=[MinValueValidator(Decimal("0.00"))],
    )  # DR-040
    materials = models.TextField(
        max_length=500,
        blank=True,
        default="",
    )  # DR-070, CON-05: free-text materials summary (no inventory tables)
    planned_start = models.DateField()  # DR-041
    planned_end = models.DateField()  # DR-041
    actual_start = models.DateTimeField(null=True, blank=True)  # DR-042
    actual_finish = models.DateField(null=True, blank=True)  # DR-043
    status = models.CharField(
        max_length=24,
        choices=Status.choices,
        default=Status.PENDING,
    )  # DR-044
    overtime_status = models.CharField(
        max_length=16,
        choices=OvertimeStatus.choices,
        default=OvertimeStatus.NOT_NEEDED,
    )  # DR-045
    satisfaction_rating = models.CharField(
        max_length=16,
        choices=SatisfactionRating.choices,
        blank=True,
        default="",
    )  # DR-046, AS-11
    feedback = models.CharField(max_length=500, blank=True, default="")  # DR-047
    confirmed_at = models.DateField(null=True, blank=True)  # DR-048
    denial_reason = models.CharField(max_length=500, blank=True, default="")  # DR-085
    request = models.OneToOneField(
        ServiceRequest,
        on_delete=models.PROTECT,
        related_name="task",
    )  # DR-086, DR-087

    class Meta:
        db_table = "task"
        constraints = [
            models.CheckConstraint(
                condition=Q(priority_level__gte=1, priority_level__lte=4),
                name="task_priority_level_range",
            ),
            models.CheckConstraint(
                condition=Q(estimated_total_cost__gte=Decimal("0.00")),
                name="task_estimated_cost_non_negative",
            ),
            models.CheckConstraint(
                condition=Q(planned_end__gte=F("planned_start")),
                name="task_planned_end_after_start",
            ),
        ]
        indexes = [
            models.Index(
                fields=["status", "-priority_level", "planned_start"],
                name="idx_task_queue_priority",
            ),  # FR-037, NFR-001
            models.Index(
                fields=["-priority_level", "planned_start", "task_id"],
                name="idx_task_priority_start",
            ),  # FR-007, FR-037, NFR-001
        ]

    def __str__(self) -> str:
        return f"Task {self.task_id} (P{self.priority_level})"


class TaskAssignment(models.Model):
    """Assignment and release record linking a task to a crew member (DR-049 to DR-050, DR-059, DR-071 to DR-072, DR-088)."""

    assignment_id = models.AutoField(primary_key=True)  # DR-049
    assigned_at = models.DateTimeField(default=timezone.now)  # DR-050
    released_at = models.DateTimeField(null=True, blank=True)  # DR-059
    release_reason = models.CharField(max_length=300, blank=True, default="")  # DR-071
    task = models.ForeignKey(
        Task,
        on_delete=models.PROTECT,
        related_name="assignments",
    )  # DR-072
    crew = models.ForeignKey(
        CrewMember,
        on_delete=models.PROTECT,
        related_name="assignments",
    )  # DR-088

    class Meta:
        db_table = "task_assignment"

    def __str__(self) -> str:
        return f"Assignment {self.assignment_id}: Task {self.task_id} -> Crew {self.crew_id}"


class AuditLogEntry(models.Model):
    """Immutable audit trail entry for state transitions and security events (DR-051 to DR-055, DR-060, DR-073 to DR-074, FR-041, BR-17)."""

    class Action(models.TextChoices):
        """Audited operational and security event types (DR-052)."""

        STATUS_CHANGE = "Status change", "Status change"
        CREW_ASSIGNMENT = "Crew assignment", "Crew assignment"
        DATE_CHANGE = "Date change", "Date change"
        PRIORITY_OVERRIDE = "Priority override", "Priority override"
        VPA_DECISION = "VPA decision", "VPA decision"
        DENIED_ACCESS = "Denied access", "Denied access"
        DENIED_DELETION = "Denied deletion", "Denied deletion"

    log_id = models.AutoField(primary_key=True)  # DR-051
    action = models.CharField(max_length=24, choices=Action.choices)  # DR-052
    old_value = models.CharField(max_length=500, blank=True, default="")  # DR-053
    new_value = models.CharField(max_length=500)  # DR-054
    reason = models.CharField(max_length=300, blank=True, default="")  # DR-060
    logged_at = models.DateTimeField(default=timezone.now)  # DR-055
    user = models.ForeignKey(
        UserAccount,
        on_delete=models.PROTECT,
        related_name="audit_logs",
    )  # DR-073
    request = models.ForeignKey(
        ServiceRequest,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="audit_logs",
    )  # DR-074

    class Meta:
        db_table = "audit_log_entry"

    def __str__(self) -> str:
        return f"AuditLog {self.log_id}: {self.action}"


class Notification(models.Model):
    """In-app notification tied to a service request and recipient user (DR-056 to DR-057, DR-061, DR-075 to DR-076, AS-12)."""

    notification_id = models.AutoField(primary_key=True)  # DR-056
    message = models.CharField(max_length=200)  # DR-057
    created_at = models.DateTimeField(default=timezone.now)  # DR-061
    read_at = models.DateTimeField(null=True, blank=True)  # AS-12
    user = models.ForeignKey(
        UserAccount,
        on_delete=models.PROTECT,
        related_name="notifications",
    )  # DR-075
    request = models.ForeignKey(
        ServiceRequest,
        on_delete=models.PROTECT,
        related_name="notifications",
    )  # DR-076

    class Meta:
        db_table = "notification"

    def __str__(self) -> str:
        return f"Notification {self.notification_id} for User {self.user_id}"
