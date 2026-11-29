"""Unit tests for the 11-entity SRS data schema (DR-001 to DR-088, FR-041, BR-17)."""

from datetime import date
from decimal import Decimal

from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.db.models import ProtectedError
from django.test import TestCase

from core.models import (
    AuditLogEntry,
    Building,
    CrewMember,
    Notification,
    Office,
    PlumbingArea,
    RequestPhoto,
    ServiceRequest,
    Task,
    TaskAssignment,
    Unit,
    UserAccount,
)


class SchemaConstraintsAndProtectTests(TestCase):
    """Verify field validators, DB check constraints, and PROTECT immutability."""

    def setUp(self) -> None:
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(
            name="Engineering Building",
            plumbing_area=PlumbingArea.A,
        )
        self.supervisor = UserAccount.objects.create(
            login_id="sup001",
            full_name="Juan Dela Cruz",
            passcode_hash="pbkdf2_sha256$dummy$salt$hash",
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
        )
        self.requester = UserAccount.objects.create(
            login_id="req001",
            full_name="Maria Santos-Reyes",
            passcode_hash="pbkdf2_sha256$dummy$salt$hash",
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            office=self.office,
        )
        self.unit = Unit.objects.create(
            name="Building and Grounds Maintenance",
            request_form_details="Standard maintenance intake form.",
            supervisor=self.supervisor,
        )
        self.crew = CrewMember.objects.create(
            full_name="Pedro Gomez",
            trade=CrewMember.Trade.PLUMBING,
            maintenance_level=2,
            plumbing_area=PlumbingArea.A,
            unit=self.unit,
        )
        self.service_request = ServiceRequest.objects.create(
            request_number="SR-2026-00001",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Leaking sink pipe under second floor restroom.",
            room_number="204",
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Replace corroded P-trap and tighten compression joint.",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("1500.00"),
            planned_start=date(2026, 12, 1),
            planned_end=date(2026, 12, 2),
            request=self.service_request,
        )

    def test_name_validator_rejects_digits(self) -> None:
        user = UserAccount(
            login_id="bad001",
            full_name="Juan 123",
            passcode_hash="hash",
            role=UserAccount.Role.REQUESTER,
        )
        with self.assertRaises(ValidationError):
            user.full_clean()

    def test_foreign_keys_enforce_protect_on_delete(self) -> None:
        with self.assertRaises(ProtectedError):
            self.office.delete()
        with self.assertRaises(ProtectedError):
            self.building.delete()
        with self.assertRaises(ProtectedError):
            self.unit.delete()
        with self.assertRaises(ProtectedError):
            self.service_request.delete()

    def test_task_planned_end_before_start_violates_check_constraint(self) -> None:
        sr2 = ServiceRequest.objects.create(
            request_number="SR-2026-00002",
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Broken wooden door hinge in faculty room.",
            room_number="101",
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                Task.objects.create(
                    description="Invalid date window",
                    urgency=Task.Urgency.NOT_URGENT,
                    cost_class=Task.CostClass.AFFORDABLE,
                    priority_level=1,
                    estimated_total_cost=Decimal("500.00"),
                    planned_start=date(2026, 12, 5),
                    planned_end=date(2026, 12, 4),
                    request=sr2,
                )

    def test_crew_level_and_photo_size_check_constraints(self) -> None:
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                CrewMember.objects.create(
                    full_name="Invalid Level Crew",
                    trade=CrewMember.Trade.GENERAL,
                    maintenance_level=5,
                    unit=self.unit,
                )
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                RequestPhoto.objects.create(
                    file_type=RequestPhoto.FileType.JPG,
                    file_size_kb=5121,
                    request=self.service_request,
                )

    def test_assignment_audit_and_notification_creation(self) -> None:
        assignment = TaskAssignment.objects.create(task=self.task, crew=self.crew)
        log = AuditLogEntry.objects.create(
            action=AuditLogEntry.Action.CREW_ASSIGNMENT,
            new_value=f"Assigned {self.crew.full_name}",
            user=self.supervisor,
            request=self.service_request,
        )
        notif = Notification.objects.create(
            message="Crew assigned to SR-2026-00001",
            user=self.requester,
            request=self.service_request,
        )
        self.assertIsNotNone(assignment.pk)
        self.assertIsNotNone(log.pk)
        self.assertIsNotNone(notif.pk)
