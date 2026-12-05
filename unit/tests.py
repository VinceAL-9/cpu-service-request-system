"""Unit tests for the Unit user-class application (IF-002)."""

from datetime import date
from decimal import Decimal

from django.db import connection
from django.test import TestCase, override_settings
from django.test.utils import CaptureQueriesContext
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
from unit.services import (
    REQUEST_STATUS_ORDER,
    get_assigned_unit,
    group_unit_tasks,
    list_unit_incoming_requests,
    list_unit_tasks,
)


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


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitIncomingRequestsDashboardTests(TestCase):
    """TC-023 / FR-023: incoming requests and current tasks grouped by status."""

    def setUp(self) -> None:
        self.passcode = "UnitPass#2026"
        passcode_hash = hash_passcode(self.passcode)

        def make_user(login_id: str, role: UserAccount.Role) -> UserAccount:
            return UserAccount.objects.create(
                login_id=login_id,
                full_name="Test User",
                passcode_hash=passcode_hash,
                role=role,
                account_status=UserAccount.AccountStatus.ACTIVE,
                is_active=True,
            )

        self.unit_staff = make_user("tc023_unit", UserAccount.Role.UNIT_STAFF)
        self.other_staff = make_user("tc023_other", UserAccount.Role.UNIT_STAFF)
        self.unitless_staff = make_user("tc023_nounit", UserAccount.Role.UNIT_STAFF)
        self.requester = make_user("tc023_req", UserAccount.Role.REQUESTER)
        self.vpa = make_user("tc023_vpa", UserAccount.Role.VPA)

        self.unit = Unit.objects.create(
            name="TC023 Carpentry Unit",
            request_form_details="Carpentry intake.",
            supervisor=self.unit_staff,
        )
        self.other_unit = Unit.objects.create(
            name="TC023 Plumbing Unit",
            request_form_details="Plumbing intake.",
            supervisor=self.other_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])
        self.other_staff.unit = self.other_unit
        self.other_staff.save(update_fields=["unit"])

        self.office = Office.objects.create(name="TC023 Office")
        self.building = Building.objects.create(name="TC023 Hall")
        self.sequence = 0
        self.login_url = reverse("core:login")
        self.dashboard_url = reverse("unit:dashboard")

    def make_request(
        self,
        unit: Unit | None,
        status: str = ServiceRequest.Status.SUBMITTED,
        building: Building | None = None,
    ) -> ServiceRequest:
        self.sequence += 1
        return ServiceRequest.objects.create(
            request_number=f"SR-2026-{23000 + self.sequence:05d}",
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="TC-023 request.",
            room_number=f"R{self.sequence}",
            requester=self.requester,
            office=self.office,
            building=building or self.building,
            unit=unit,
            status=status,
        )

    def make_task(
        self,
        unit: Unit | None,
        description: str,
        status: str = Task.Status.PENDING,
        priority: int = 2,
        start: date = date(2026, 12, 1),
        building: Building | None = None,
    ) -> Task:
        return Task.objects.create(
            description=description,
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=priority,
            estimated_total_cost=Decimal("500.00"),
            planned_start=start,
            planned_end=start,
            status=status,
            request=self.make_request(unit, ServiceRequest.Status.PROCESSED, building),
        )

    def login(self, user: UserAccount) -> None:
        self.client.post(
            self.login_url,
            data={"login_id": user.login_id, "passcode": self.passcode},
            secure=True,
        )

    def test_tc023_requests_grouped_in_status_order_for_own_unit_only(self) -> None:
        declined = self.make_request(self.unit, ServiceRequest.Status.DECLINED)
        submitted = self.make_request(self.unit, ServiceRequest.Status.SUBMITTED)
        processed = self.make_request(self.unit, ServiceRequest.Status.PROCESSED)
        for_vpa = self.make_request(self.unit, ServiceRequest.Status.FOR_VPA_APPROVAL)
        self.make_request(self.other_unit, ServiceRequest.Status.SUBMITTED)
        self.make_request(None, ServiceRequest.Status.SUBMITTED)

        groups = list_unit_incoming_requests(self.unit_staff)
        self.assertEqual(
            [(g["status"], g["requests"]) for g in groups],
            [
                ("Submitted", [submitted]),
                ("For VPA Approval", [for_vpa]),
                ("Processed", [processed]),
                ("Declined", [declined]),
            ],
        )

        self.login(self.unit_staff)
        body = self.client.get(self.dashboard_url, secure=True).content.decode("utf-8")
        self.assertIn("Incoming requests", body)
        positions = [
            body.index(f"{label} (1)")
            for label in ("Submitted", "For VPA Approval", "Processed", "Declined")
        ]
        self.assertEqual(positions, sorted(positions))
        self.assertIn(f"{self.building.name}, Room {submitted.room_number}", body)

    def test_tc023_tasks_grouped_by_status_keeping_priority_order(self) -> None:
        discarded = self.make_task(
            self.unit, "Discarded job", Task.Status.DISCARDED, priority=4
        )
        low = self.make_task(self.unit, "Pending low", Task.Status.PENDING, priority=1)
        late_high = self.make_task(
            self.unit, "Pending late high", Task.Status.PENDING, 4, date(2026, 12, 9)
        )
        early_high = self.make_task(
            self.unit, "Pending early high", Task.Status.PENDING, 4, date(2026, 12, 2)
        )
        in_progress = self.make_task(
            self.unit, "In progress job", Task.Status.IN_PROGRESS, priority=3
        )
        awaiting = self.make_task(
            self.unit, "Awaiting job", Task.Status.AWAITING_APPROVAL, priority=1
        )
        finished = self.make_task(
            self.unit, "Finished job", Task.Status.FINISHED, priority=2
        )
        confirmed = self.make_task(
            self.unit, "Confirmed job", Task.Status.CONFIRMED, priority=2
        )

        groups = group_unit_tasks(list_unit_tasks(self.unit_staff))
        self.assertEqual(
            [(g["status"], g["tasks"]) for g in groups],
            [
                ("Pending", [early_high, late_high, low]),
                ("Awaiting Approval", [awaiting]),
                ("In Progress", [in_progress]),
                ("Finished", [finished]),
                ("Confirmed", [confirmed]),
                ("Discarded", [discarded]),
            ],
        )

        self.login(self.unit_staff)
        body = self.client.get(self.dashboard_url, secure=True).content.decode("utf-8")
        headings = [
            "Pending (3)",
            "Awaiting Approval (1)",
            "In Progress (1)",
            "Finished (1)",
            "Confirmed (1)",
        ]
        positions = [body.index(h) for h in [*headings, "Discarded (1)"]]
        self.assertEqual(positions, sorted(positions))
        self.assertLess(
            body.index("Pending early high"), body.index("Pending late high")
        )
        self.assertLess(body.index("Pending late high"), body.index("Pending low"))
        self.assertLess(body.index("Pending low"), body.index("Awaiting job"))

    def test_tc023_other_units_requests_and_tasks_never_appear(self) -> None:
        own_request = self.make_request(self.unit)
        self.make_task(self.unit, "Own unit task")
        foreign_request = self.make_request(self.other_unit)
        foreign_task = self.make_task(self.other_unit, "Foreign unit task")
        unrouted = self.make_request(None)

        visible_requests = [
            r
            for g in list_unit_incoming_requests(self.unit_staff)
            for r in g["requests"]
        ]
        self.assertIn(own_request, visible_requests)
        self.assertNotIn(foreign_request, visible_requests)
        self.assertNotIn(foreign_task.request, visible_requests)
        self.assertNotIn(unrouted, visible_requests)
        self.assertNotIn(foreign_task, list(list_unit_tasks(self.unit_staff)))

        self.login(self.unit_staff)
        body = self.client.get(self.dashboard_url, secure=True).content.decode("utf-8")
        self.assertIn(own_request.request_number, body)
        self.assertIn("Own unit task", body)
        self.assertNotIn(foreign_request.request_number, body)
        self.assertNotIn(foreign_task.request.request_number, body)
        self.assertNotIn(unrouted.request_number, body)
        self.assertNotIn("Foreign unit task", body)

    def test_tc023_unit_without_requests_or_tasks_shows_empty_messages(self) -> None:
        self.make_request(self.other_unit)
        self.make_task(self.other_unit, "Foreign unit task")

        self.assertEqual(list_unit_incoming_requests(self.unit_staff), [])
        self.login(self.unit_staff)
        response = self.client.get(self.dashboard_url, secure=True)
        body = response.content.decode("utf-8")
        self.assertEqual(response.status_code, 200)
        self.assertIn("No requests have been routed to your unit yet", body)
        self.assertIn("No tasks are assigned to your unit yet", body)
        self.assertNotIn("<table", body)

    def test_tc023_unitless_staff_sees_no_unrouted_requests(self) -> None:
        unrouted = self.make_request(None)
        self.assertEqual(list_unit_incoming_requests(self.unitless_staff), [])

        self.login(self.unitless_staff)
        body = self.client.get(self.dashboard_url, secure=True).content.decode("utf-8")
        self.assertNotIn(unrouted.request_number, body)
        self.assertIn("Requests are unavailable without an assigned unit", body)

    def test_tc023_non_unit_staff_roles_are_denied(self) -> None:
        for user in (self.requester, self.vpa):
            with self.subTest(role=user.role):
                with self.assertRaises(PermissionError):
                    list_unit_incoming_requests(user)
                self.client.logout()
                self.login(user)
                response = self.client.get(self.dashboard_url, secure=True)
                self.assertEqual(response.status_code, 403)
                self.assertEqual(
                    response.content.decode("utf-8"), ACCESS_DENIED_MESSAGE
                )
                self.assertTrue(
                    AuditLogEntry.objects.filter(
                        action=AuditLogEntry.Action.DENIED_ACCESS,
                        user=user,
                        new_value=self.dashboard_url,
                    ).exists()
                )

    def test_tc023_dashboard_query_count_is_constant_as_rows_grow(self) -> None:
        self.make_request(self.unit)
        self.make_task(self.unit, "Seed task")
        self.login(self.unit_staff)

        with CaptureQueriesContext(connection) as baseline:
            self.assertEqual(
                self.client.get(self.dashboard_url, secure=True).status_code, 200
            )

        task_statuses = list(Task.Status.values)
        for index, request_status in enumerate(REQUEST_STATUS_ORDER * 3):
            building = Building.objects.create(name=f"TC023 Annex {index}")
            self.make_request(self.unit, request_status, building)
            self.make_task(
                self.unit,
                f"Grown task {index}",
                task_statuses[index % len(task_statuses)],
                priority=index % 4 + 1,
                building=building,
            )

        with self.assertNumQueries(len(baseline.captured_queries)):
            response = self.client.get(self.dashboard_url, secure=True)
        self.assertContains(response, "Grown task 11")
