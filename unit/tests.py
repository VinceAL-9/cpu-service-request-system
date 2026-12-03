"""Unit tests for the Unit user-class application (IF-002)."""

from datetime import date
from decimal import Decimal

from django.test import TestCase, override_settings
from django.urls import reverse

from core.auth import ACCESS_DENIED_MESSAGE, hash_passcode
from core.models import (
    AuditLogEntry,
    Building,
    Office,
    ServiceRequest,
    Task,
    Unit,
    UserAccount,
)
from unit.services import get_assigned_unit, list_unit_tasks


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitApplicationTests(TestCase):
    """Verify Unit routes, role isolation, and unit-scoping services."""

    def setUp(self) -> None:
        self.passcode = "UnitPass#2026"
        passcode_hash = hash_passcode(self.passcode)

        self.unit_staff = UserAccount.objects.create(
            login_id="unit_app_01",
            full_name="Roberto Lim",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Electrical Maintenance Unit",
            request_form_details="Electrical servicing intake form.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="req_unit_test",
            full_name="Liza Tan",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.login_url = reverse("core:login")
        self.unit_dashboard_url = reverse("unit:dashboard")

    def test_unit_dashboard_renders_if002_for_unit_staff_only(self) -> None:
        self.assertEqual(self.unit_dashboard_url, "/unit/")

        anon_resp = self.client.get(self.unit_dashboard_url, secure=True)
        self.assertEqual(anon_resp.status_code, 302)
        self.assertEqual(anon_resp["Location"], self.login_url)

        self.client.post(
            self.login_url,
            data={"login_id": self.unit_staff.login_id, "passcode": self.passcode},
            secure=True,
        )
        resp = self.client.get(self.unit_dashboard_url, secure=True)
        self.assertEqual(resp.status_code, 200)
        body = resp.content.decode("utf-8")
        self.assertIn("IF-002", body)
        self.assertIn("Prioritized tasks", body)
        self.assertEqual(resp.context["unit"], self.unit)
        self.assertNotIn("assigned_unit", resp.context)
        self.assertNotIn("IF-001", body)
        self.assertNotIn("IF-003", body)

    def test_cross_role_access_to_unit_dashboard_is_denied_and_audited(self) -> None:
        self.client.post(
            self.login_url,
            data={"login_id": self.requester.login_id, "passcode": self.passcode},
            secure=True,
        )
        resp = self.client.get(self.unit_dashboard_url, secure=True)
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.DENIED_ACCESS,
                user=self.requester,
                new_value=self.unit_dashboard_url,
            ).exists()
        )

    def test_get_assigned_unit_enforces_unit_staff_role(self) -> None:
        self.assertEqual(get_assigned_unit(self.unit_staff), self.unit)
        with self.assertRaises(PermissionError):
            get_assigned_unit(self.requester)

    def test_task_list_sorts_by_priority_then_planned_start(self) -> None:
        office = Office.objects.create(name="Finance Office")
        building = Building.objects.create(name="Main Building")

        lower_priority_request = ServiceRequest.objects.create(
            request_number="SR-2026-90001",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Lower priority task in this unit.",
            room_number="101",
            requester=self.requester,
            office=office,
            building=building,
            unit=self.unit,
        )
        earlier_tied_request = ServiceRequest.objects.create(
            request_number="SR-2026-90002",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Earlier tied task in this unit.",
            room_number="102",
            requester=self.requester,
            office=office,
            building=building,
            unit=self.unit,
        )
        later_tied_request = ServiceRequest.objects.create(
            request_number="SR-2026-90003",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Later tied task in this unit.",
            room_number="103",
            requester=self.requester,
            office=office,
            building=building,
            unit=self.unit,
        )

        lower = Task.objects.create(
            description="Lower priority",
            urgency=Task.Urgency.NOT_URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=2,
            estimated_total_cost=Decimal("500.00"),
            planned_start=date(2026, 11, 1),
            planned_end=date(2026, 11, 2),
            request=lower_priority_request,
        )
        later = Task.objects.create(
            description="Later tied",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=4,
            estimated_total_cost=Decimal("1000.00"),
            planned_start=date(2026, 12, 10),
            planned_end=date(2026, 12, 11),
            request=later_tied_request,
        )
        earlier = Task.objects.create(
            description="Earlier tied",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=4,
            estimated_total_cost=Decimal("1000.00"),
            planned_start=date(2026, 12, 1),
            planned_end=date(2026, 12, 2),
            request=earlier_tied_request,
        )

        tasks = list(list_unit_tasks(self.unit_staff))
        self.assertEqual(tasks, [earlier, later, lower])

        self.client.post(
            self.login_url,
            data={"login_id": self.unit_staff.login_id, "passcode": self.passcode},
            secure=True,
        )
        response = self.client.get(self.unit_dashboard_url, secure=True)
        body = response.content.decode("utf-8")
        self.assertEqual(response.status_code, 200)
        self.assertLess(body.index("Earlier tied"), body.index("Later tied"))
        self.assertLess(body.index("Later tied"), body.index("Lower priority"))
