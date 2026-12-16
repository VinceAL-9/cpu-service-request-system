"""Unit tests for the Unit user-class application (IF-002)."""

from datetime import date, timedelta
from decimal import Decimal
from unittest.mock import patch

from django.db import connection
from django.core.cache import cache
from django.db import DatabaseError
from django.http import HttpResponse
from django.test import SimpleTestCase, TestCase, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from core.approvals import (
    forward_over_budget_task_to_vpa,
    list_over_budget_requests_for_vpa,
    list_overtime_tasks_for_vpa,
)

from core.auth import (
    ACCESS_DENIED_MESSAGE,
    SESSION_USER_ID_KEY,
    UNIT_STAFF_COOLDOWN_SECONDS,
    hash_passcode,
)
from core.models import (
    AuditLogEntry,
    Building,
    CrewMember,
    Notification,
    Office,
    ServiceRequest,
    Task,
    TaskAssignment,
    Unit,
    UserAccount,
)
from unit.services import (
    COST_CLASS_REQUIRED_MESSAGE,
    DATE_CHANGE_REASON_REQUIRED_MESSAGE,
    INVALID_ESTIMATED_COST_MESSAGE,
    INVALID_PLANNED_DATES_MESSAGE,
    INVALID_COST_CLASS_MESSAGE,
    INVALID_URGENCY_MESSAGE,
    NOT_SENT_TO_VPA_MESSAGE,
    URGENCY_REQUIRED_MESSAGE,
    TaskBudgetForwardingError,
    TaskOvertimeEscalationError,
    TaskRecordingError,
    TaskRescheduleError,
    TaskPriorityError,
    derive_priority_level,
    determine_task_budget_status,
    forward_over_budget_task,
    get_assigned_unit,
    list_unit_tasks,
    record_task_for_request,
    reschedule_task_dates,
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
        self.passcode = "UnitPass#202615"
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
        self.assertLess(body.rindex("Earlier tied"), body.rindex("Later tied"))
        self.assertLess(body.rindex("Later tied"), body.rindex("Lower priority"))


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitIncomingRequestsDashboardTests(TestCase):
    """TC-023 / FR-023: incoming requests and current tasks grouped by status."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "UnitPass#202615"
        self.vpa_passcode = "VpaPasscode#20261234"
        passcode_hash = hash_passcode(self.passcode)
        vpa_passcode_hash = hash_passcode(self.vpa_passcode)

        def make_user(login_id: str, role: UserAccount.Role) -> UserAccount:
            return UserAccount.objects.create(
                login_id=login_id,
                full_name="Test User",
                passcode_hash=(
                    vpa_passcode_hash
                    if role == UserAccount.Role.VPA
                    else passcode_hash
                ),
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
        passcode = (
            self.vpa_passcode
            if user.role == UserAccount.Role.VPA
            else self.passcode
        )
        response = self.client.post(
            self.login_url,
            data={"login_id": user.login_id, "passcode": passcode},
            secure=True,
        )
        self.assertEqual(response.status_code, 302)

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


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class TaskConversionViewTests(TestCase):
    """Verify the Unit staff HTTP workflow for converting requests into Tasks."""

    def setUp(self) -> None:
        self.passcode = "UnitPass#202615"
        passcode_hash = hash_passcode(self.passcode)
        self.unit_staff = UserAccount.objects.create(
            login_id="unit_convert_01",
            full_name="Roberto Lim",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.other_unit_staff = UserAccount.objects.create(
            login_id="unit_convert_02",
            full_name="Nora Santos",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.requester = UserAccount.objects.create(
            login_id="requester_convert_01",
            full_name="Liza Tan",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Conversion Unit",
            request_form_details="Conversion intake.",
            supervisor=self.unit_staff,
        )
        self.other_unit = Unit.objects.create(
            name="Other Conversion Unit",
            request_form_details="Other intake.",
            supervisor=self.other_unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])
        self.other_unit_staff.unit = self.other_unit
        self.other_unit_staff.save(update_fields=["unit"])
        self.office = Office.objects.create(name="Engineering Office")
        self.building = Building.objects.create(name="Engineering Building")
        self.service_request = ServiceRequest.objects.create(
            request_number="SR-2026-98001",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Repair the leaking laboratory faucet.",
            room_number="204",
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.other_request = ServiceRequest.objects.create(
            request_number="SR-2026-98002",
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Repair the broken cabinet hinge.",
            room_number="205",
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.other_unit,
        )
        self.login_url = reverse("core:login")
        self.dashboard_url = reverse("unit:dashboard")
        self.convert_url = reverse(
            "unit:task_convert",
            kwargs={"request_id": self.service_request.request_id},
        )

    def _login(self, user: UserAccount) -> None:
        response = self.client.post(
            self.login_url,
            data={"login_id": user.login_id, "passcode": self.passcode},
            secure=True,
        )
        self.assertEqual(response.status_code, 302)

    def _valid_payload(self) -> dict[str, str]:
        return {
            "description": "Replace faucet cartridge and test for leaks.",
            "urgency": Task.Urgency.URGENT,
            "cost_class": Task.CostClass.AFFORDABLE,
            "estimated_total_cost": "2500.00",
            "materials": "Faucet cartridge, plumber tape",
            "planned_start": "2026-12-07",
            "planned_end": "2026-12-08",
        }

    def test_dashboard_and_conversion_form_show_only_own_submitted_requests(self) -> None:
        self._login(self.unit_staff)

        dashboard = self.client.get(self.dashboard_url, secure=True)
        self.assertEqual(dashboard.status_code, 200)
        body = dashboard.content.decode("utf-8")
        self.assertIn(self.service_request.request_number, body)
        self.assertNotIn(self.other_request.request_number, body)

        form_page = self.client.get(self.convert_url, secure=True)
        self.assertEqual(form_page.status_code, 200)
        self.assertContains(form_page, "Convert service request to task")
        self.assertContains(form_page, self.service_request.details)

    def test_successful_conversion_creates_task_and_audit_log(self) -> None:
        self._login(self.unit_staff)

        response = self.client.post(
            self.convert_url,
            data=self._valid_payload(),
            secure=True,
        )

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], self.dashboard_url)
        task = Task.objects.get(request=self.service_request)
        self.assertEqual(task.priority_level, 3)
        self.assertEqual(task.status, Task.Status.PENDING)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.STATUS_CHANGE,
                request=self.service_request,
                user=self.unit_staff,
            ).exists()
        )

    def test_fr027_equal_budget_conversion_routes_to_pending(self) -> None:
        """Verify FR-027 equality boundary through HTTP task conversion."""

        self._login(self.unit_staff)

        self.unit.budget_limit = Decimal("100000.00")
        self.unit.save(update_fields=["budget_limit"])

        payload = self._valid_payload()
        payload["estimated_total_cost"] = "100000.00"

        with patch(
            "unit.services.forward_over_budget_task_to_vpa"
        ) as forward_mock:
            response = self.client.post(
                self.convert_url,
                data=payload,
                secure=True,
            )

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], self.dashboard_url)

        task = Task.objects.get(request=self.service_request)

        self.assertEqual(
            task.estimated_total_cost,
            self.unit.budget_limit,
        )
        self.assertEqual(task.status, Task.Status.PENDING)
        self.assertEqual(task.priority_level, 3)

        self.assertIn(
            task,
            list(list_unit_tasks(self.unit_staff)),
        )

        self.assertNotIn(
            self.service_request,
            list(list_over_budget_requests_for_vpa()),
        )

        self.assertFalse(
            Notification.objects.filter(
                request=self.service_request,
                user__role=UserAccount.Role.VPA,
            ).exists()
        )

        forward_mock.assert_not_called()

    def test_fr027_invalid_cost_preserves_conversion_form(self) -> None:
        """Verify FR-027 invalid cost rejection and form-state preservation."""

        self._login(self.unit_staff)

        invalid_costs = (
            "abc",
            "-1.00",
            "",
        )

        for cost in invalid_costs:
            with self.subTest(cost=cost):
                payload = self._valid_payload()
                payload["estimated_total_cost"] = cost

                with patch(
                    "unit.views.record_task_for_request"
                ) as record_mock, patch(
                    "unit.services.determine_task_budget_status"
                ) as budget_mock, patch(
                    "unit.services.forward_over_budget_task_to_vpa"
                ) as forward_mock:

                    response = self.client.post(
                        self.convert_url,
                        data=payload,
                        secure=True,
                    )

                self.assertEqual(response.status_code, 400)

                self.assertTemplateUsed(
                    response,
                    "unit/task_convert.html",
                )

                self.assertContains(
                    response,
                    "Convert service request to task",
                    status_code=400,
                )

                self.assertContains(
                    response,
                    "Please correct the highlighted fields.",
                    status_code=400,
                )

                form = response.context["form"]

                self.assertTrue(form.is_bound)
                self.assertIn(
                    "estimated_total_cost",
                    form.errors,
                )

                for field_name, submitted_value in payload.items():
                    self.assertEqual(
                        form[field_name].value(),
                        submitted_value,
                    )

                self.assertFalse(
                    Task.objects.filter(
                        request=self.service_request,
                    ).exists()
                )

                self.service_request.refresh_from_db()

                self.assertEqual(
                    self.service_request.status,
                    ServiceRequest.Status.SUBMITTED,
                )

                self.assertFalse(
                    Notification.objects.filter(
                        request=self.service_request,
                    ).exists()
                )

                record_mock.assert_not_called()
                budget_mock.assert_not_called()
                forward_mock.assert_not_called()

    def test_invalid_conversion_does_not_create_task(self) -> None:
        self._login(self.unit_staff)
        payload = self._valid_payload()
        payload["planned_end"] = "2026-12-05"

        response = self.client.post(self.convert_url, data=payload, secure=True)

        self.assertEqual(response.status_code, 400)
        self.assertContains(
            response,
            "Planned end cannot be before planned start.",
            status_code=400,
        )
        self.assertFalse(Task.objects.filter(request=self.service_request).exists())

    def test_cross_unit_conversion_is_denied_and_audited(self) -> None:
        self._login(self.unit_staff)
        other_url = reverse(
            "unit:task_convert",
            kwargs={"request_id": self.other_request.request_id},
        )

        response = self.client.get(other_url, secure=True)

        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.DENIED_ACCESS,
                user=self.unit_staff,
                new_value=other_url,
            ).exists()
        )

    def test_duplicate_conversion_is_rejected(self) -> None:
        self._login(self.unit_staff)
        self.client.post(self.convert_url, data=self._valid_payload(), secure=True)

        response = self.client.post(
            self.convert_url,
            data=self._valid_payload(),
            secure=True,
        )

        self.assertEqual(response.status_code, 409)
        self.assertContains(
            response,
            "A task already exists for this service request.",
            status_code=409,
        )
        self.assertEqual(Task.objects.filter(request=self.service_request).count(), 1)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitStaffLoginTests(TestCase):
    """Verify Unit staff login, passcode validation, cooldown, and dashboard navigation."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "UnitPass#202615"
        passcode_hash = hash_passcode(self.passcode)
        self.supervisor = UserAccount.objects.create(
            login_id="unit_supervisor_01",
            full_name="Roberto Lim",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.secretary = UserAccount.objects.create(
            login_id="unit_secretary_01",
            full_name="Liza Tan",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance Unit",
            request_form_details="Facilities maintenance intake.",
            supervisor=self.supervisor,
            secretary=self.secretary,
        )
        self.supervisor.unit = self.unit
        self.supervisor.save(update_fields=["unit"])
        self.secretary.unit = self.unit
        self.secretary.save(update_fields=["unit"])
        self.login_url = reverse("unit:login")
        self.dashboard_url = reverse("unit:dashboard")

    def tearDown(self) -> None:
        cache.clear()

    def _submit_login(self, login_id: str, passcode: str) -> HttpResponse:
        return self.client.post(
            self.login_url,
            data={"login_id": login_id, "passcode": passcode},
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )

    def test_supervisor_and_secretary_login_open_unit_dashboard(self) -> None:
        for account in (self.supervisor, self.secretary):
            with self.subTest(role_account=account.login_id):
                self.client.logout()
                response = self._submit_login(account.login_id, self.passcode)
                self.assertEqual(response.status_code, 302)
                self.assertEqual(response["Location"], self.dashboard_url)
                self.assertEqual(
                    self.client.session.get(SESSION_USER_ID_KEY),
                    account.user_id,
                )

                dashboard = self.client.get(self.dashboard_url, secure=True)
                self.assertEqual(dashboard.status_code, 200)
                self.assertContains(dashboard, "Prioritized tasks")
                self.assertContains(dashboard, account.full_name)
                self.assertContains(dashboard, "Signed in successfully.")

    def test_unknown_and_incorrect_credentials_use_the_same_failure_message(
        self,
    ) -> None:
        unknown = self._submit_login("unknown_supervisor", self.passcode)
        with self.assertLogs("core.auth", level="WARNING") as auth_logs:
            incorrect = self._submit_login(self.supervisor.login_id, "WrongPasscode15")

        self.assertEqual(unknown.status_code, 401)
        self.assertEqual(incorrect.status_code, 401)
        self.assertEqual(
            unknown.context["error_message"], incorrect.context["error_message"]
        )
        self.assertNotIn(self.passcode, unknown.content.decode("utf-8"))
        self.assertNotIn("WrongPasscode15", incorrect.content.decode("utf-8"))
        self.assertNotIn("WrongPasscode15", "\n".join(auth_logs.output))
        self.assertNotIn(SESSION_USER_ID_KEY, self.client.session)

    def test_passcode_must_be_exactly_15_characters(self) -> None:
        for passcode in ("Short", "UnitPass#202615X"):
            with self.subTest(passcode_length=len(passcode)):
                cache.clear()
                response = self._submit_login(self.supervisor.login_id, passcode)
                self.assertEqual(response.status_code, 401)
                self.assertEqual(
                    response.headers.get("Retry-After"),
                    str(UNIT_STAFF_COOLDOWN_SECONDS),
                )
                self.assertIn(
                    "Invalid supervisor ID or passcode",
                    response.content.decode("utf-8"),
                )

    def test_failed_attempt_enforces_five_second_cooldown_then_allows_login(
        self,
    ) -> None:
        now = timezone.now()
        with patch("core.auth.timezone.now", return_value=now):
            failed = self._submit_login(self.supervisor.login_id, "WrongPasscode15")
            self.assertEqual(failed.status_code, 401)
            self.assertEqual(
                failed.headers.get("Retry-After"),
                str(UNIT_STAFF_COOLDOWN_SECONDS),
            )

            blocked = self._submit_login(self.supervisor.login_id, self.passcode)
            self.assertEqual(blocked.status_code, 429)
            self.assertEqual(
                blocked.headers.get("Retry-After"),
                str(UNIT_STAFF_COOLDOWN_SECONDS),
            )
            self.assertIn("Too many attempts", blocked.content.decode("utf-8"))

        with patch(
            "core.auth.timezone.now",
            return_value=now + timedelta(seconds=UNIT_STAFF_COOLDOWN_SECONDS),
        ):
            allowed = self._submit_login(self.supervisor.login_id, self.passcode)
        self.assertEqual(allowed.status_code, 302)
        self.assertEqual(allowed["Location"], self.dashboard_url)

    def test_shared_login_cannot_bypass_unit_staff_cooldown(self) -> None:
        shared_login = reverse("core:login")
        failed = self.client.post(
            shared_login,
            data={"login_id": self.supervisor.login_id, "passcode": "WrongPasscode15"},
            secure=True,
        )
        self.assertEqual(failed.status_code, 401)

        still_blocked = self.client.post(
            shared_login,
            data={"login_id": self.supervisor.login_id, "passcode": self.passcode},
            secure=True,
        )
        self.assertEqual(still_blocked.status_code, 401)
        self.assertNotIn("Too many attempts", still_blocked.content.decode("utf-8"))

        unknown = self.client.post(
            shared_login,
            data={"login_id": "unknown_supervisor", "passcode": self.passcode},
            secure=True,
        )
        self.assertEqual(unknown.status_code, 401)
        self.assertEqual(
            still_blocked.context["error_message"],
            unknown.context["error_message"],
        )

        blocked = self._submit_login(self.supervisor.login_id, self.passcode)
        self.assertEqual(blocked.status_code, 429)


class TaskBudgetForwardingTests(TestCase):
    """Verify FR-026 and FR-027 budget routing, VPA forwarding, and failure handling."""

    def setUp(self) -> None:
        passcode_hash = hash_passcode("UnitPass#202615")
        self.unit_staff = UserAccount.objects.create(
            login_id="unit_fr26_01",
            full_name="Roberto Lim",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS maintenance intake.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])

        self.other_unit_staff = UserAccount.objects.create(
            login_id="unit_fr26_02",
            full_name="Marco Santos",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.other_unit = Unit.objects.create(
            name="Auxiliary Services Unit",
            budget_limit=Decimal("50000.00"),
            request_form_details="Auxiliary intake.",
            supervisor=self.other_unit_staff,
        )
        self.other_unit_staff.unit = self.other_unit
        self.other_unit_staff.save(update_fields=["unit"])

        self.vpa = UserAccount.objects.create(
            login_id="vpa_fr26_01",
            full_name="Dr. Elena Cruz",
            passcode_hash=hash_passcode("VpaPasscode#20261234"),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.requester = UserAccount.objects.create(
            login_id="req_fr26_01",
            full_name="Liza Tan",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Uy Building")
        self._seq = 1

    def _create_request_and_task(self, *, cost: Decimal) -> tuple[ServiceRequest, Task]:
        number = f"SR-2026-{93000 + self._seq:05d}"
        self._seq += 1
        req = ServiceRequest.objects.create(
            request_number=number,
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Repair facility fixture.",
            room_number="204",
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        task = Task.objects.create(
            description="Scheduled maintenance work",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.SIGNIFICANT,
            priority_level=4,
            estimated_total_cost=cost,
            planned_start=date(2026, 12, 7),
            planned_end=date(2026, 12, 10),
            request=req,
        )
        return req, task

    def test_at_or_below_budget_limit_does_not_forward_to_vpa(self) -> None:
        req, task = self._create_request_and_task(cost=Decimal("100000.00"))

        result = forward_over_budget_task(actor=self.unit_staff, task=task)
        req.refresh_from_db()

        self.assertEqual(result.status, Task.Status.PENDING)
        self.assertEqual(req.status, ServiceRequest.Status.SUBMITTED)
        self.assertNotIn(req, list(list_over_budget_requests_for_vpa()))
        self.assertFalse(
            Notification.objects.filter(request=req, user=self.vpa).exists()
        )

    def test_over_budget_task_sets_awaiting_approval_and_forwards_to_vpa(self) -> None:
        req, task = self._create_request_and_task(cost=Decimal("100000.01"))

        result = forward_over_budget_task(actor=self.unit_staff, task=task)
        req.refresh_from_db()
        task.refresh_from_db()

        self.assertEqual(result.status, Task.Status.AWAITING_APPROVAL)
        self.assertEqual(task.status, Task.Status.AWAITING_APPROVAL)
        self.assertEqual(req.status, ServiceRequest.Status.FOR_VPA_APPROVAL)
        self.assertIn(req, list(list_over_budget_requests_for_vpa()))
        self.assertIn(task, list(list_unit_tasks(self.unit_staff)))

        notif = Notification.objects.get(request=req, user=self.vpa)
        self.assertIn(req.request_number, notif.message)
        self.assertIn(str(task.task_id), notif.message)

        audit = AuditLogEntry.objects.get(
            action=AuditLogEntry.Action.STATUS_CHANGE,
            request=req,
            user=self.unit_staff,
        )
        self.assertIn(ServiceRequest.Status.FOR_VPA_APPROVAL, audit.new_value)
        self.assertIn(Task.Status.AWAITING_APPROVAL, audit.new_value)

    def test_forwarding_failure_keeps_awaiting_approval_logs_failure_and_allows_retry(
        self,
    ) -> None:
        req, task = self._create_request_and_task(cost=Decimal("150000.00"))

        with patch(
            "core.approvals.Notification.objects.create",
            side_effect=DatabaseError("simulated VPA notification failure"),
        ):
            with self.assertRaises(TaskBudgetForwardingError) as ctx:
                forward_over_budget_task(actor=self.unit_staff, task=task)

        self.assertEqual(ctx.exception.message, NOT_SENT_TO_VPA_MESSAGE)
        req.refresh_from_db()
        task.refresh_from_db()
        self.assertEqual(task.status, Task.Status.AWAITING_APPROVAL)
        self.assertEqual(req.status, ServiceRequest.Status.FOR_VPA_APPROVAL)
        self.assertIn(task, list(list_unit_tasks(self.unit_staff)))
        self.assertFalse(
            Notification.objects.filter(request=req, user=self.vpa).exists()
        )

        failure_audit = AuditLogEntry.objects.filter(
            action=AuditLogEntry.Action.STATUS_CHANGE,
            request=req,
            user=self.unit_staff,
            old_value=Task.Status.AWAITING_APPROVAL,
            new_value=Task.Status.AWAITING_APPROVAL,
        ).first()
        self.assertIsNotNone(failure_audit)
        assert failure_audit is not None
        self.assertIn(NOT_SENT_TO_VPA_MESSAGE, failure_audit.reason)

        retried = forward_over_budget_task(actor=self.unit_staff, task=task)
        self.assertEqual(retried.status, Task.Status.AWAITING_APPROVAL)
        self.assertTrue(
            Notification.objects.filter(request=req, user=self.vpa).exists()
        )

    def test_audit_log_failure_cancels_status_transition(self) -> None:
        req, task = self._create_request_and_task(cost=Decimal("200000.00"))

        with patch(
            "unit.services.AuditLogEntry.objects.create",
            side_effect=DatabaseError("simulated audit log failure"),
        ):
            with self.assertRaises(TaskBudgetForwardingError) as ctx:
                forward_over_budget_task(actor=self.unit_staff, task=task)

        self.assertEqual(ctx.exception.error_code, "save_failed")
        req.refresh_from_db()
        task.refresh_from_db()
        self.assertEqual(task.status, Task.Status.PENDING)
        self.assertEqual(req.status, ServiceRequest.Status.SUBMITTED)

    def test_authorization_and_core_contract_guards(self) -> None:
        req, task = self._create_request_and_task(cost=Decimal("120000.00"))

        with self.assertRaises(PermissionError):
            forward_over_budget_task(actor=self.other_unit_staff, task=task)

        with self.assertRaises(PermissionError):
            forward_over_budget_task(actor=self.requester, task=task)

        with self.assertRaises(ValueError):
            forward_over_budget_task_to_vpa(service_request=req, task=task)

    def test_fr027_within_budget_tasks_remain_pending(self) -> None:
        """Verify FR-027 within-budget routing, including the equality boundary."""

        costs = (
            Decimal("0.00"),
            Decimal("50000.00"),
            Decimal("99999.99"),
            Decimal("100000.00"),
        )

        for cost in costs:
            with self.subTest(cost=cost):
                req, task = self._create_request_and_task(cost=cost)

                with patch(
                    "unit.services.forward_over_budget_task_to_vpa"
                ) as forward_mock:
                    result = forward_over_budget_task(
                        actor=self.unit_staff,
                        task=task,
                    )

                task.refresh_from_db()
                req.refresh_from_db()

                self.assertEqual(result.status, Task.Status.PENDING)
                self.assertEqual(task.status, Task.Status.PENDING)

                self.assertIn(
                    task,
                    list(list_unit_tasks(self.unit_staff)),
                )

                self.assertNotIn(
                    req,
                    list(list_over_budget_requests_for_vpa()),
                )

                self.assertFalse(
                    Notification.objects.filter(
                        request=req,
                        user__role=UserAccount.Role.VPA,
                    ).exists()
                )

                forward_mock.assert_not_called()

    def test_fr027_zero_cost_with_zero_budget_remains_pending(self) -> None:
        """Verify FR-027 when estimated cost and budget limit are both zero."""

        self.unit.budget_limit = Decimal("0.00")
        self.unit.save(update_fields=["budget_limit"])

        req, task = self._create_request_and_task(
            cost=Decimal("0.00"),
        )

        with patch(
            "unit.services.forward_over_budget_task_to_vpa"
        ) as forward_mock:
            result = forward_over_budget_task(
                actor=self.unit_staff,
                task=task,
            )

        task.refresh_from_db()

        self.assertEqual(result.status, Task.Status.PENDING)
        self.assertEqual(task.status, Task.Status.PENDING)

        self.assertNotIn(
            req,
            list(list_over_budget_requests_for_vpa()),
        )

        self.assertFalse(
            Notification.objects.filter(
                request=req,
                user__role=UserAccount.Role.VPA,
            ).exists()
        )

        forward_mock.assert_not_called()


class TaskPriorityDerivationTests(TestCase):
    """Verify FR-025 automatic priority derivation from urgency and cost class."""

    def test_derive_priority_level_matrix(self) -> None:
        cases = [
            (Task.Urgency.URGENT, Task.CostClass.SIGNIFICANT, 4),
            (Task.Urgency.URGENT, Task.CostClass.AFFORDABLE, 3),
            (Task.Urgency.NOT_URGENT, Task.CostClass.SIGNIFICANT, 2),
            (Task.Urgency.NOT_URGENT, Task.CostClass.AFFORDABLE, 1),
        ]
        for urgency, cost_class, expected_priority in cases:
            with self.subTest(urgency=urgency, cost_class=cost_class):
                self.assertEqual(
                    derive_priority_level(urgency, cost_class), expected_priority
                )

    def test_empty_or_invalid_inputs_raise_field_errors(self) -> None:
        invalid_cases = [
            ("", Task.CostClass.AFFORDABLE, "urgency", URGENCY_REQUIRED_MESSAGE),
            (None, Task.CostClass.SIGNIFICANT, "urgency", URGENCY_REQUIRED_MESSAGE),
            ("   ", Task.CostClass.SIGNIFICANT, "urgency", URGENCY_REQUIRED_MESSAGE),
            ("High", Task.CostClass.AFFORDABLE, "urgency", INVALID_URGENCY_MESSAGE),
            (Task.Urgency.URGENT, "", "cost_class", COST_CLASS_REQUIRED_MESSAGE),
            (Task.Urgency.NOT_URGENT, None, "cost_class", COST_CLASS_REQUIRED_MESSAGE),
            (Task.Urgency.NOT_URGENT, "   ", "cost_class", COST_CLASS_REQUIRED_MESSAGE),
            (
                Task.Urgency.URGENT,
                "Expensive",
                "cost_class",
                INVALID_COST_CLASS_MESSAGE,
            ),
        ]
        for urgency, cost_class, expected_field, expected_msg in invalid_cases:
            with self.subTest(urgency=urgency, cost_class=cost_class):
                with self.assertRaises(TaskPriorityError) as ctx:
                    derive_priority_level(urgency, cost_class)
                self.assertEqual(ctx.exception.error_code, "invalid_priority_inputs")
                self.assertEqual(
                    ctx.exception.field_errors[expected_field], expected_msg
                )

    def test_both_missing_reports_both_field_errors(self) -> None:
        with self.assertRaises(TaskPriorityError) as ctx:
            derive_priority_level("", "")
        self.assertEqual(
            ctx.exception.field_errors,
            {
                "urgency": URGENCY_REQUIRED_MESSAGE,
                "cost_class": COST_CLASS_REQUIRED_MESSAGE,
            },
        )


class TaskRecordingIntegrationTests(TestCase):
    """Verify FR-025 + FR-026, and FR-027 end-to-end backend recording, validation, and audit rollback."""

    def setUp(self) -> None:
        passcode_hash = hash_passcode("UnitPass#202615")
        self.unit_staff = UserAccount.objects.create(
            login_id="unit_rec_01",
            full_name="Roberto Lim",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS maintenance intake.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])

        self.vpa = UserAccount.objects.create(
            login_id="vpa_rec_01",
            full_name="Dr. Elena Cruz",
            passcode_hash=hash_passcode("VpaPasscode#20261234"),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.requester = UserAccount.objects.create(
            login_id="req_rec_01",
            full_name="Liza Tan",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Uy Building")
        self._seq = 1

    def _create_request(self) -> ServiceRequest:
        number = f"SR-2026-{94000 + self._seq:05d}"
        self._seq += 1
        return ServiceRequest.objects.create(
            request_number=number,
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Repair broken cabinet hinges.",
            room_number="204",
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )

    def test_missing_urgency_or_cost_class_does_not_save_task(self) -> None:
        req = self._create_request()
        with self.assertRaises(TaskPriorityError) as ctx:
            record_task_for_request(
                actor=self.unit_staff,
                service_request=req,
                description="Fix door",
                urgency="",
                cost_class=Task.CostClass.AFFORDABLE,
                estimated_total_cost=Decimal("500.00"),
                planned_start=date(2026, 12, 6),
                planned_end=date(2026, 12, 7),
            )
        self.assertEqual(
            ctx.exception.field_errors["urgency"], URGENCY_REQUIRED_MESSAGE
        )
        self.assertFalse(Task.objects.filter(request=req).exists())

    def test_within_budget_records_pending_with_derived_priority(self) -> None:
        """Verify FR-027 task conversion, including the equality boundary."""

        costs = (
            Decimal("0.00"),
            Decimal("2500.00"),
            Decimal("50000.00"),
            Decimal("99999.99"),
            Decimal("100000.00"),
        )

        for cost in costs:
            with self.subTest(cost=cost):
                req = self._create_request()

                with patch(
                    "unit.services.forward_over_budget_task_to_vpa"
                ) as forward_mock:
                    task = record_task_for_request(
                        actor=self.unit_staff,
                        service_request=req,
                        description="Replace door lock",
                        urgency=Task.Urgency.URGENT,
                        cost_class=Task.CostClass.AFFORDABLE,
                        estimated_total_cost=cost,
                        planned_start=date(2026, 12, 7),
                        planned_end=date(2026, 12, 8),
                    )

                task.refresh_from_db()
                req.refresh_from_db()

                self.assertEqual(task.priority_level, 3)
                self.assertEqual(task.status, Task.Status.PENDING)
                self.assertEqual(task.estimated_total_cost, cost)

                self.assertIn(
                    task,
                    list(list_unit_tasks(self.unit_staff)),
                )

                self.assertNotIn(
                    req,
                    list(list_over_budget_requests_for_vpa()),
                )

                self.assertFalse(
                    Notification.objects.filter(request=req).exists()
                )

                forward_mock.assert_not_called()

    def test_over_budget_records_awaiting_approval_derives_priority_and_forwards(
        self,
    ) -> None:
        req = self._create_request()
        task = record_task_for_request(
            actor=self.unit_staff,
            service_request=req,
            description="Major roof overhaul",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.SIGNIFICANT,
            estimated_total_cost=Decimal("150000.00"),
            planned_start=date(2026, 12, 7),
            planned_end=date(2026, 12, 12),
        )
        req.refresh_from_db()
        self.assertEqual(task.priority_level, 4)
        self.assertEqual(task.status, Task.Status.AWAITING_APPROVAL)
        self.assertEqual(req.status, ServiceRequest.Status.FOR_VPA_APPROVAL)
        self.assertTrue(
            Notification.objects.filter(request=req, user=self.vpa).exists()
        )

    def test_invalid_cost_and_dates_do_not_save_task(self) -> None:
        req = self._create_request()
        with self.assertRaises(TaskRecordingError) as ctx_cost:
            record_task_for_request(
                actor=self.unit_staff,
                service_request=req,
                description="Invalid cost",
                urgency=Task.Urgency.NOT_URGENT,
                cost_class=Task.CostClass.AFFORDABLE,
                estimated_total_cost="-1.00",
                planned_start=date(2026, 12, 6),
                planned_end=date(2026, 12, 7),
            )
        self.assertEqual(
            ctx_cost.exception.field_errors["estimated_total_cost"],
            INVALID_ESTIMATED_COST_MESSAGE,
        )

        with self.assertRaises(TaskRecordingError) as ctx_dates:
            record_task_for_request(
                actor=self.unit_staff,
                service_request=req,
                description="Invalid dates",
                urgency=Task.Urgency.NOT_URGENT,
                cost_class=Task.CostClass.AFFORDABLE,
                estimated_total_cost="100.00",
                planned_start=date(2026, 12, 10),
                planned_end=date(2026, 12, 8),
            )
        self.assertEqual(
            ctx_dates.exception.field_errors["planned_end"],
            INVALID_PLANNED_DATES_MESSAGE,
        )
        self.assertFalse(Task.objects.filter(request=req).exists())

    def test_fr027_invalid_cost_prevents_task_creation(self) -> None:
        """Verify FR-027 defers invalid cost handling to FR-024."""

        invalid_costs = (
            "abc",
            "-1.00",
            "",
            None,
        )

        for cost in invalid_costs:
            with self.subTest(cost=cost):
                req = self._create_request()

                with patch(
                    "unit.services.determine_task_budget_status"
                ) as budget_mock, patch(
                    "unit.services.forward_over_budget_task_to_vpa"
                ) as forward_mock:

                    with self.assertRaises(TaskRecordingError) as ctx:
                        record_task_for_request(
                            actor=self.unit_staff,
                            service_request=req,
                            description="Repair facility fixture",
                            urgency=Task.Urgency.URGENT,
                            cost_class=Task.CostClass.AFFORDABLE,
                            estimated_total_cost=cost,
                            planned_start=date(2026, 12, 6),
                            planned_end=date(2026, 12, 7),
                        )

                self.assertEqual(
                    ctx.exception.field_errors["estimated_total_cost"],
                    INVALID_ESTIMATED_COST_MESSAGE,
                )

                req.refresh_from_db()

                self.assertFalse(
                    Task.objects.filter(request=req).exists()
                )

                self.assertEqual(
                    req.status,
                    ServiceRequest.Status.SUBMITTED,
                )

                self.assertFalse(
                    Notification.objects.filter(request=req).exists()
                )

                budget_mock.assert_not_called()
                forward_mock.assert_not_called()
    def test_audit_log_failure_rolls_back_task_creation(self) -> None:
        req = self._create_request()
        with patch(
            "unit.services.AuditLogEntry.objects.create",
            side_effect=DatabaseError("simulated audit log failure"),
        ):
            with self.assertRaises(TaskRecordingError) as ctx:
                record_task_for_request(
                    actor=self.unit_staff,
                    service_request=req,
                    description="Audit failure task",
                    urgency=Task.Urgency.URGENT,
                    cost_class=Task.CostClass.SIGNIFICANT,
                    estimated_total_cost=Decimal("200000.00"),
                    planned_start=date(2026, 12, 7),
                    planned_end=date(2026, 12, 9),
                )
        self.assertEqual(ctx.exception.error_code, "save_failed")
        req.refresh_from_db()
        self.assertEqual(req.status, ServiceRequest.Status.SUBMITTED)
        self.assertFalse(Task.objects.filter(request=req).exists())


class TaskBudgetStatusTests(SimpleTestCase):
    """Verify initial budget-status decisions (FR-026, FR-027)."""

    def test_budget_status_decision(self) -> None:
        """Verify below, equal, and above-budget status decisions."""

        cases = (
            ("0.00", "100000.00", Task.Status.PENDING),
            ("50000.00", "100000.00", Task.Status.PENDING),
            ("99999.99", "100000.00", Task.Status.PENDING),
            ("100000.00", "100000.00", Task.Status.PENDING),
            ("100000.01", "100000.00", Task.Status.AWAITING_APPROVAL),
            ("0.00", "0.00", Task.Status.PENDING),
            ("0.01", "0.00", Task.Status.AWAITING_APPROVAL),
            ("25000.00", "25000.00", Task.Status.PENDING),
        )

        for cost, budget, expected_status in cases:
            with self.subTest(cost=cost, budget=budget):
                result = determine_task_budget_status(
                    estimated_total_cost=Decimal(cost),
                    budget_limit=Decimal(budget),
                )

                self.assertEqual(result, expected_status)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class WeekendOvertimeEscalationTC006Tests(TestCase):
    """TC-006: Weekend date detection and automatic overtime escalation/cancellation (FR-006, BR-015, DR-044, DR-048, Figure 8.2)."""

    def setUp(self) -> None:
        cache.clear()
        self.staff_passcode = "UnitStaff#2026!"
        self.vpa_passcode = "Vpa#2026!Overtime06"
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")
        self.unit_staff = UserAccount.objects.create(
            login_id="sup_tc006",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.other_staff = UserAccount.objects.create(
            login_id="sup_other_tc006",
            full_name="Engr. Clara Reyes",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS standard request form.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])
        self.other_unit = Unit.objects.create(
            name="Campus Security",
            budget_limit=Decimal("50000.00"),
            request_form_details="Security form.",
            supervisor=self.other_staff,
        )
        self.other_staff.unit = self.other_unit
        self.other_staff.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="req_tc006",
            full_name="Prof. Mario Santos",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.vpa = UserAccount.objects.create(
            login_id="vpa_tc006",
            full_name="Dr. Elena Mendoza",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.login_url = reverse("unit:login")
        self.dashboard_url = reverse("unit:dashboard")
        self._req_counter = 1

    def tearDown(self) -> None:
        cache.clear()

    def _create_request(self) -> ServiceRequest:
        number = f"SR-2026-60{self._req_counter:03d}"
        self._req_counter += 1
        return ServiceRequest.objects.create(
            request_number=number,
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Repair auditorium seating and door hinges.",
            room_number="105",
            status=ServiceRequest.Status.SUBMITTED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )

    def _login_unit_staff(self, user: UserAccount | None = None) -> None:
        actor = user or self.unit_staff
        resp = self.client.post(
            self.login_url,
            data={"login_id": actor.login_id, "passcode": self.staff_passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def test_tc006_weekend_planned_start_escalates_to_vpa_on_creation(self) -> None:
        for weekend_date in (date(2026, 12, 5), date(2026, 12, 6)):  # Saturday, Sunday
            with self.subTest(planned_start=weekend_date.isoformat()):
                req = self._create_request()
                task = record_task_for_request(
                    actor=self.unit_staff,
                    service_request=req,
                    description="Weekend HVAC duct repair",
                    urgency=Task.Urgency.URGENT,
                    cost_class=Task.CostClass.AFFORDABLE,
                    estimated_total_cost=Decimal("5000.00"),
                    planned_start=weekend_date,
                    planned_end=weekend_date + timedelta(days=1),
                )

                task.refresh_from_db()
                req.refresh_from_db()

                self.assertEqual(task.status, Task.Status.PENDING)
                self.assertEqual(task.overtime_status, Task.OvertimeStatus.AWAITING_VPA)
                self.assertEqual(req.status, ServiceRequest.Status.SUBMITTED)
                self.assertIn(task, list(list_overtime_tasks_for_vpa()))
                self.assertTrue(
                    Notification.objects.filter(
                        request=req,
                        user=self.vpa,
                        message__icontains="overtime",
                    ).exists()
                )
                self.assertTrue(
                    AuditLogEntry.objects.filter(
                        action=AuditLogEntry.Action.STATUS_CHANGE,
                        request=req,
                        user=self.unit_staff,
                        new_value=f"Overtime: {Task.OvertimeStatus.AWAITING_VPA}",
                    ).exists()
                )

    def test_tc006_weekday_planned_start_sets_not_needed_without_escalation(self) -> None:
        weekdays = (
            date(2026, 12, 7),   # Monday
            date(2026, 12, 8),   # Tuesday
            date(2026, 12, 9),   # Wednesday
            date(2026, 12, 10),  # Thursday
            date(2026, 12, 11),  # Friday
        )
        for weekday in weekdays:
            with self.subTest(planned_start=weekday.isoformat()):
                req = self._create_request()
                task = record_task_for_request(
                    actor=self.unit_staff,
                    service_request=req,
                    description="Weekday maintenance",
                    urgency=Task.Urgency.NOT_URGENT,
                    cost_class=Task.CostClass.AFFORDABLE,
                    estimated_total_cost=Decimal("1000.00"),
                    planned_start=weekday,
                    planned_end=weekday,
                )

                task.refresh_from_db()
                self.assertEqual(task.overtime_status, Task.OvertimeStatus.NOT_NEEDED)
                self.assertNotIn(task, list(list_overtime_tasks_for_vpa()))
                self.assertFalse(
                    Notification.objects.filter(request=req, user=self.vpa).exists()
                )

    def test_tc006_over_budget_and_weekend_task_escalates_both(self) -> None:
        req = self._create_request()
        task = record_task_for_request(
            actor=self.unit_staff,
            service_request=req,
            description="Major weekend electrical overhaul",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.SIGNIFICANT,
            estimated_total_cost=Decimal("150000.00"),
            planned_start=date(2026, 12, 5),
            planned_end=date(2026, 12, 6),
        )
        task.refresh_from_db()
        req.refresh_from_db()

        self.assertEqual(task.status, Task.Status.AWAITING_APPROVAL)
        self.assertEqual(req.status, ServiceRequest.Status.FOR_VPA_APPROVAL)
        self.assertEqual(task.overtime_status, Task.OvertimeStatus.AWAITING_VPA)
        self.assertIn(req, list(list_over_budget_requests_for_vpa()))
        self.assertIn(task, list(list_overtime_tasks_for_vpa()))
        self.assertEqual(
            Notification.objects.filter(request=req, user=self.vpa).count(),
            2,
        )

    def test_tc006_moving_planned_start_to_weekday_cancels_awaiting_vpa_overtime(self) -> None:
        req = self._create_request()
        task = record_task_for_request(
            actor=self.unit_staff,
            service_request=req,
            description="Saturday pipe replacement",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            estimated_total_cost=Decimal("2500.00"),
            planned_start=date(2026, 12, 5),
            planned_end=date(2026, 12, 6),
        )
        self.assertEqual(task.overtime_status, Task.OvertimeStatus.AWAITING_VPA)
        self.assertIn(task, list(list_overtime_tasks_for_vpa()))

        updated = reschedule_task_dates(
            actor=self.unit_staff,
            task=task,
            planned_start=date(2026, 12, 7),  # Monday
            planned_end=date(2026, 12, 8),
            reason="Moved to Monday regular hours to avoid weekend overtime.",
        )

        updated.refresh_from_db()
        self.assertEqual(updated.planned_start, date(2026, 12, 7))
        self.assertEqual(updated.planned_end, date(2026, 12, 8))
        self.assertEqual(updated.overtime_status, Task.OvertimeStatus.NOT_NEEDED)
        self.assertNotIn(updated, list(list_overtime_tasks_for_vpa()))
        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.DATE_CHANGE,
                request=req,
                user=self.unit_staff,
                old_value="Start: 2026-12-05, End: 2026-12-06",
                new_value="Start: 2026-12-07, End: 2026-12-08",
                reason="Moved to Monday regular hours to avoid weekend overtime.",
            ).exists()
        )
        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.STATUS_CHANGE,
                request=req,
                user=self.unit_staff,
                old_value=f"Overtime: {Task.OvertimeStatus.AWAITING_VPA}",
                new_value=f"Overtime: {Task.OvertimeStatus.NOT_NEEDED}",
            ).exists()
        )

    def test_tc006_moving_weekday_task_to_weekend_escalates_overtime(self) -> None:
        req = self._create_request()
        task = record_task_for_request(
            actor=self.unit_staff,
            service_request=req,
            description="Library AC maintenance",
            urgency=Task.Urgency.NOT_URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            estimated_total_cost=Decimal("2500.00"),
            planned_start=date(2026, 12, 7),
            planned_end=date(2026, 12, 8),
        )
        self.assertEqual(task.overtime_status, Task.OvertimeStatus.NOT_NEEDED)

        updated = reschedule_task_dates(
            actor=self.unit_staff,
            task=task,
            planned_start=date(2026, 12, 13),  # Sunday
            planned_end=date(2026, 12, 14),
            reason="Library closed on Sunday; safer to perform maintenance then.",
        )
        updated.refresh_from_db()
        self.assertEqual(updated.overtime_status, Task.OvertimeStatus.AWAITING_VPA)
        self.assertIn(updated, list(list_overtime_tasks_for_vpa()))
        self.assertTrue(
            Notification.objects.filter(
                request=req,
                user=self.vpa,
                message__icontains="2026-12-13",
            ).exists()
        )

    def test_tc006_reschedule_to_weekday_preserves_decided_overtime_status(self) -> None:
        for decided_status in (
            Task.OvertimeStatus.APPROVED,
            Task.OvertimeStatus.DECLINED,
        ):
            with self.subTest(decided_status=decided_status):
                req = self._create_request()
                task = record_task_for_request(
                    actor=self.unit_staff,
                    service_request=req,
                    description="Decided overtime task",
                    urgency=Task.Urgency.URGENT,
                    cost_class=Task.CostClass.AFFORDABLE,
                    estimated_total_cost=Decimal("1000.00"),
                    planned_start=date(2026, 12, 5),
                    planned_end=date(2026, 12, 6),
                )
                task.overtime_status = decided_status
                task.save(update_fields=["overtime_status"])

                updated = reschedule_task_dates(
                    actor=self.unit_staff,
                    task=task,
                    planned_start=date(2026, 12, 8),
                    planned_end=date(2026, 12, 9),
                    reason="Moved after VPA decision.",
                )
                updated.refresh_from_db()
                self.assertEqual(updated.overtime_status, decided_status)

    def test_tc006_reschedule_requires_reason_and_valid_dates(self) -> None:
        req = self._create_request()
        task = record_task_for_request(
            actor=self.unit_staff,
            service_request=req,
            description="Validation task",
            urgency=Task.Urgency.NOT_URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            estimated_total_cost=Decimal("500.00"),
            planned_start=date(2026, 12, 5),
            planned_end=date(2026, 12, 6),
        )
        with self.assertRaises(TaskRescheduleError) as ctx:
            reschedule_task_dates(
                actor=self.unit_staff,
                task=task,
                planned_start=date(2026, 12, 7),
                planned_end=date(2026, 12, 8),
                reason="   ",
            )
        self.assertEqual(ctx.exception.field_errors["reason"], DATE_CHANGE_REASON_REQUIRED_MESSAGE)
        task.refresh_from_db()
        self.assertEqual(task.planned_start, date(2026, 12, 5))
        self.assertEqual(task.overtime_status, Task.OvertimeStatus.AWAITING_VPA)

    def test_tc006_overtime_escalation_failure_keeps_task_awaiting_vpa_and_logs(self) -> None:
        req = self._create_request()
        with patch(
            "unit.services.escalate_overtime",
            side_effect=DatabaseError("simulated notification failure"),
        ):
            with self.assertRaises(TaskOvertimeEscalationError) as ctx:
                record_task_for_request(
                    actor=self.unit_staff,
                    service_request=req,
                    description="Weekend failure task",
                    urgency=Task.Urgency.URGENT,
                    cost_class=Task.CostClass.AFFORDABLE,
                    estimated_total_cost=Decimal("1000.00"),
                    planned_start=date(2026, 12, 5),
                    planned_end=date(2026, 12, 5),
                )
        self.assertEqual(ctx.exception.message, NOT_SENT_TO_VPA_MESSAGE)
        task = Task.objects.get(request=req)
        self.assertEqual(task.overtime_status, Task.OvertimeStatus.AWAITING_VPA)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                request=req,
                reason__icontains=NOT_SENT_TO_VPA_MESSAGE,
            ).exists()
        )

    def test_tc006_http_task_conversion_and_reschedule_workflow(self) -> None:
        self._login_unit_staff()
        req = self._create_request()
        convert_url = reverse("unit:task_convert", kwargs={"request_id": req.request_id})

        # 1. Convert on Saturday -> overtime_status = Awaiting VPA
        resp_convert = self.client.post(
            convert_url,
            data={
                "description": "Saturday generator inspection",
                "urgency": Task.Urgency.URGENT,
                "cost_class": Task.CostClass.AFFORDABLE,
                "estimated_total_cost": "3000.00",
                "materials": "Tester, safety gear",
                "planned_start": "2026-12-05",
                "planned_end": "2026-12-05",
            },
            secure=True,
        )
        self.assertEqual(resp_convert.status_code, 302)
        task = Task.objects.get(request=req)
        self.assertEqual(task.overtime_status, Task.OvertimeStatus.AWAITING_VPA)

        # Dashboard shows Overtime column & Reschedule action
        dash_resp = self.client.get(self.dashboard_url, secure=True)
        self.assertEqual(dash_resp.status_code, 200)
        self.assertContains(dash_resp, "Awaiting VPA")
        reschedule_url = reverse("unit:task_reschedule", kwargs={"task_id": task.task_id})
        self.assertContains(dash_resp, reschedule_url)

        # 2. Reschedule without reason -> 400 validation error
        bad_resp = self.client.post(
            reschedule_url,
            data={
                "planned_start": "2026-12-07",
                "planned_end": "2026-12-07",
                "reason": "",
            },
            secure=True,
        )
        self.assertEqual(bad_resp.status_code, 400)
        task.refresh_from_db()
        self.assertEqual(task.overtime_status, Task.OvertimeStatus.AWAITING_VPA)

        # 3. Reschedule to Monday with reason -> cancels overtime
        ok_resp = self.client.post(
            reschedule_url,
            data={
                "planned_start": "2026-12-07",
                "planned_end": "2026-12-07",
                "reason": "Moved to Monday morning.",
            },
            secure=True,
        )
        self.assertEqual(ok_resp.status_code, 302)
        task.refresh_from_db()
        self.assertEqual(task.overtime_status, Task.OvertimeStatus.NOT_NEEDED)

        # 4. Cross-unit staff denied access to reschedule
        self.client.post(reverse("core:logout"), secure=True)
        self._login_unit_staff(self.other_staff)
        forbidden = self.client.get(reschedule_url, secure=True)
        self.assertEqual(forbidden.status_code, 403)
        self.assertEqual(forbidden.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitCrewAssignmentTC030Tests(TestCase):
    """TC-030: Unit Secretary/Supervisor assigns AVAILABLE crew to open task, sets OCCUPIED, audits, and blocks Finished tasks (FR-030, UC-05, DR-049, DR-077, FR-042)."""

    def setUp(self) -> None:
        self.staff_passcode = "UnitStaff#2026!"
        self.unit_staff = UserAccount.objects.create(
            login_id="unit_tc030",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.other_staff = UserAccount.objects.create(
            login_id="unit_tc030_other",
            full_name="Engr. Other Unit",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS maintenance form.",
            supervisor=self.unit_staff,
        )
        self.other_unit = Unit.objects.create(
            name="Campus Grounds Unit",
            budget_limit=Decimal("50000.00"),
            request_form_details="Grounds form.",
            supervisor=self.other_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])
        self.other_staff.unit = self.other_unit
        self.other_staff.save(update_fields=["unit"])

        self.office = Office.objects.create(name="College of Science")
        self.building = Building.objects.create(name="Roblee Science Hall")
        self.requester = UserAccount.objects.create(
            login_id="req_tc030",
            full_name="Prof. Mario Santos",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )

        self.crew_available = CrewMember.objects.create(
            full_name="Pedro Garcia",
            trade=CrewMember.Trade.PLUMBING,
            maintenance_level=3,
            status=CrewMember.Status.AVAILABLE,
            unit=self.unit,
        )
        self.crew_unavailable = CrewMember.objects.create(
            full_name="Mario OnLeave",
            trade=CrewMember.Trade.CARPENTRY,
            maintenance_level=2,
            status=CrewMember.Status.UNAVAILABLE,
            unit=self.unit,
        )
        self.other_unit_crew = CrewMember.objects.create(
            full_name="External Grounds Crew",
            trade=CrewMember.Trade.GENERAL,
            maintenance_level=1,
            status=CrewMember.Status.AVAILABLE,
            unit=self.other_unit,
        )

        self.service_request = ServiceRequest.objects.create(
            request_number="SR-2026-03001",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Repair leaking laboratory faucet in RS-204.",
            room_number="RS-204",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Replace laboratory faucet cartridge",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("850.00"),
            planned_start=date(2026, 12, 14),
            planned_end=date(2026, 12, 15),
            status=Task.Status.PENDING,
            request=self.service_request,
        )

        self.login_url = reverse("core:login")
        self.logout_url = reverse("core:logout")
        self.assign_url = reverse(
            "unit:task_assign_crew",
            kwargs={"task_id": self.task.task_id},
        )

    def _login_as(self, user: UserAccount) -> None:
        resp = self.client.post(
            self.login_url,
            data={"login_id": user.login_id, "passcode": self.staff_passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def test_tc030_assign_available_crew_records_assignment_sets_occupied_and_audits(self) -> None:
        self._login_as(self.unit_staff)

        get_resp = self.client.get(self.assign_url, secure=True)
        self.assertEqual(get_resp.status_code, 200)
        self.assertContains(get_resp, self.crew_available.full_name)
        self.assertNotContains(get_resp, self.crew_unavailable.full_name)

        post_resp = self.client.post(
            self.assign_url,
            data={"crew_id": str(self.crew_available.crew_id)},
            secure=True,
        )
        self.assertEqual(post_resp.status_code, 302)
        self.assertEqual(post_resp["Location"], self.assign_url)

        assignment = TaskAssignment.objects.get(
            task=self.task,
            crew=self.crew_available,
            released_at__isnull=True,
        )
        self.assertIsNotNone(assignment.assigned_at)

        self.crew_available.refresh_from_db()
        self.assertEqual(self.crew_available.status, CrewMember.Status.OCCUPIED)

        audit = AuditLogEntry.objects.get(
            action=AuditLogEntry.Action.CREW_ASSIGNMENT,
            request=self.service_request,
            user=self.unit_staff,
        )
        self.assertIn(self.crew_available.full_name, audit.new_value)
        self.assertIn(CrewMember.Status.OCCUPIED, audit.new_value)

        # Duplicate assignment to same task is rejected (409)
        dup_resp = self.client.post(
            self.assign_url,
            data={"crew_id": str(self.crew_available.crew_id)},
            secure=True,
        )
        self.assertEqual(dup_resp.status_code, 409)
        self.assertContains(dup_resp, "Already assigned to this task.", status_code=409)

    def test_tc030_finished_task_rejects_assignment_and_preserves_crew_available(self) -> None:
        from unit.services import TASK_ALREADY_FINISHED_MESSAGE

        self._login_as(self.unit_staff)
        self.task.status = Task.Status.FINISHED
        self.task.save(update_fields=["status"])

        resp = self.client.post(
            self.assign_url,
            data={"crew_id": str(self.crew_available.crew_id)},
            secure=True,
        )
        self.assertEqual(resp.status_code, 409)
        self.assertIn(TASK_ALREADY_FINISHED_MESSAGE, resp.content.decode("utf-8"))

        self.assertEqual(TaskAssignment.objects.count(), 0)
        self.crew_available.refresh_from_db()
        self.assertEqual(self.crew_available.status, CrewMember.Status.AVAILABLE)
        self.assertEqual(
            AuditLogEntry.objects.filter(action=AuditLogEntry.Action.CREW_ASSIGNMENT).count(),
            0,
        )

    def test_tc030_unavailable_crew_db_rollback_and_cross_unit_guards(self) -> None:
        from unit.services import ASSIGNMENT_NOT_SAVED_MESSAGE, CREW_UNAVAILABLE_MESSAGE

        self._login_as(self.unit_staff)

        # UNAVAILABLE crew rejected (409)
        unavail_resp = self.client.post(
            self.assign_url,
            data={"crew_id": str(self.crew_unavailable.crew_id)},
            secure=True,
        )
        self.assertEqual(unavail_resp.status_code, 409)
        self.assertIn(CREW_UNAVAILABLE_MESSAGE, unavail_resp.content.decode("utf-8"))

        # Cross-unit crew rejected (403)
        cross_crew = self.client.post(
            self.assign_url,
            data={"crew_id": str(self.other_unit_crew.crew_id)},
            secure=True,
        )
        self.assertEqual(cross_crew.status_code, 403)
        self.assertEqual(cross_crew.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)

        # DB error on AuditLogEntry rolls back atomically
        with patch(
            "unit.services.AuditLogEntry.objects.create",
            side_effect=DatabaseError("simulated audit failure"),
        ):
            fail_resp = self.client.post(
                self.assign_url,
                data={"crew_id": str(self.crew_available.crew_id)},
                secure=True,
            )
        self.assertEqual(fail_resp.status_code, 500)
        self.assertIn(ASSIGNMENT_NOT_SAVED_MESSAGE, fail_resp.content.decode("utf-8"))
        self.assertEqual(TaskAssignment.objects.count(), 0)
        self.crew_available.refresh_from_db()
        self.assertEqual(self.crew_available.status, CrewMember.Status.AVAILABLE)

        # Cross-unit staff denied access to task assignment screen (403)
        self.client.post(self.logout_url, secure=True)
        self._login_as(self.other_staff)
        cross_task = self.client.get(self.assign_url, secure=True)
        self.assertEqual(cross_task.status_code, 403)
        self.assertEqual(cross_task.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitCrewReassignmentTC031Tests(TestCase):
    """TC-031: Pull OCCUPIED crew onto higher-priority task with mandatory releaseReason (FR-031, BR-016, DR-050, DR-054, DR-088, FR-042)."""

    def setUp(self) -> None:
        self.staff_passcode = "UnitStaff#2026!"
        self.unit_staff = UserAccount.objects.create(
            login_id="unit_tc031",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS maintenance form.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])

        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="New Valentine Hall")
        self.requester = UserAccount.objects.create(
            login_id="req_tc031",
            full_name="Prof. Mario Santos",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )

        self.crew = CrewMember.objects.create(
            full_name="Pedro Garcia",
            trade=CrewMember.Trade.PLUMBING,
            maintenance_level=3,
            status=CrewMember.Status.OCCUPIED,
            unit=self.unit,
        )

        self.low_req = ServiceRequest.objects.create(
            request_number="SR-2026-03101",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Fix minor dripping faucet in room 101.",
            room_number="101",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.low_task = Task.objects.create(
            description="Minor faucet drip repair",
            urgency=Task.Urgency.NOT_URGENT,
            cost_class=Task.CostClass.SIGNIFICANT,
            priority_level=2,
            estimated_total_cost=Decimal("1200.00"),
            planned_start=date(2026, 12, 14),
            planned_end=date(2026, 12, 15),
            status=Task.Status.IN_PROGRESS,
            request=self.low_req,
        )
        self.old_assignment = TaskAssignment.objects.create(
            task=self.low_task,
            crew=self.crew,
        )

        self.high_req = ServiceRequest.objects.create(
            request_number="SR-2026-03102",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Emergency burst main pipe in NV103.",
            room_number="NV103",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.high_task = Task.objects.create(
            description="Emergency NV103 main pipe burst",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.SIGNIFICANT,
            priority_level=4,
            estimated_total_cost=Decimal("25000.00"),
            planned_start=date(2026, 12, 14),
            planned_end=date(2026, 12, 14),
            status=Task.Status.PENDING,
            request=self.high_req,
        )

        self.equal_req = ServiceRequest.objects.create(
            request_number="SR-2026-03103",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Another priority 2 plumbing job.",
            room_number="104",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.equal_task = Task.objects.create(
            description="Equal priority sink job",
            urgency=Task.Urgency.NOT_URGENT,
            cost_class=Task.CostClass.SIGNIFICANT,
            priority_level=2,
            estimated_total_cost=Decimal("1000.00"),
            planned_start=date(2026, 12, 14),
            planned_end=date(2026, 12, 15),
            status=Task.Status.PENDING,
            request=self.equal_req,
        )

        self.login_url = reverse("core:login")
        self.high_assign_url = reverse(
            "unit:task_assign_crew",
            kwargs={"task_id": self.high_task.task_id},
        )
        self.equal_assign_url = reverse(
            "unit:task_assign_crew",
            kwargs={"task_id": self.equal_task.task_id},
        )

    def _login_unit_staff(self) -> None:
        resp = self.client.post(
            self.login_url,
            data={"login_id": self.unit_staff.login_id, "passcode": self.staff_passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def test_tc031_pull_occupied_crew_to_higher_priority_task_records_release_and_audits(self) -> None:
        self._login_unit_staff()

        get_resp = self.client.get(self.high_assign_url, secure=True)
        self.assertEqual(get_resp.status_code, 200)
        self.assertContains(get_resp, self.crew.full_name)

        reason = "Urgent main pipe burst in NV103 requires immediate plumbing lead."
        resp = self.client.post(
            self.high_assign_url,
            data={
                "crew_id": str(self.crew.crew_id),
                "release_reason": reason,
            },
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], self.high_assign_url)

        self.old_assignment.refresh_from_db()
        self.assertIsNotNone(self.old_assignment.released_at)
        assert self.old_assignment.released_at is not None
        self.assertGreaterEqual(self.old_assignment.released_at, self.old_assignment.assigned_at)
        self.assertEqual(self.old_assignment.release_reason, reason)

        new_assignment = TaskAssignment.objects.get(
            task=self.high_task,
            crew=self.crew,
            released_at__isnull=True,
        )
        self.assertIsNotNone(new_assignment.assigned_at)

        self.crew.refresh_from_db()
        self.assertEqual(self.crew.status, CrewMember.Status.OCCUPIED)

        audit = AuditLogEntry.objects.get(
            action=AuditLogEntry.Action.CREW_ASSIGNMENT,
            request=self.high_req,
            user=self.unit_staff,
        )
        self.assertEqual(audit.reason, reason)
        self.assertIn(f"Task #{self.low_task.task_id}", audit.old_value)
        self.assertIn(f"Task #{self.high_task.task_id}", audit.new_value)

    def test_tc031_empty_or_overlong_release_reason_cancels_move_cleanly(self) -> None:
        from unit.services import (
            RELEASE_REASON_MAX_LENGTH,
            RELEASE_REASON_REQUIRED_MESSAGE,
            RELEASE_REASON_TOO_LONG_MESSAGE,
        )

        self._login_unit_staff()

        for empty_reason in ("", "   ", "\t\n"):
            with self.subTest(empty_reason=repr(empty_reason)):
                resp = self.client.post(
                    self.high_assign_url,
                    data={
                        "crew_id": str(self.crew.crew_id),
                        "release_reason": empty_reason,
                    },
                    secure=True,
                )
                self.assertEqual(resp.status_code, 400)
                self.assertIn(RELEASE_REASON_REQUIRED_MESSAGE, resp.content.decode("utf-8"))

                self.old_assignment.refresh_from_db()
                self.assertIsNone(self.old_assignment.released_at)
                self.assertEqual(self.old_assignment.release_reason, "")
                self.assertFalse(
                    TaskAssignment.objects.filter(task=self.high_task, crew=self.crew).exists()
                )
                self.assertEqual(AuditLogEntry.objects.count(), 0)

        # Over 300 chars rejected
        too_long = "R" * (RELEASE_REASON_MAX_LENGTH + 1)
        resp_long = self.client.post(
            self.high_assign_url,
            data={"crew_id": str(self.crew.crew_id), "release_reason": too_long},
            secure=True,
        )
        self.assertEqual(resp_long.status_code, 400)
        self.assertIn(RELEASE_REASON_TOO_LONG_MESSAGE, resp_long.content.decode("utf-8"))
        self.old_assignment.refresh_from_db()
        self.assertIsNone(self.old_assignment.released_at)

        # Exact 300-character boundary succeeds
        exact_300 = "R" * RELEASE_REASON_MAX_LENGTH
        resp_ok = self.client.post(
            self.high_assign_url,
            data={"crew_id": str(self.crew.crew_id), "release_reason": exact_300},
            secure=True,
        )
        self.assertEqual(resp_ok.status_code, 302)
        self.old_assignment.refresh_from_db()
        self.assertEqual(self.old_assignment.release_reason, exact_300)

    def test_tc031_equal_or_lower_priority_rejected_and_db_failure_rolls_back(self) -> None:
        from unit.services import (
            ASSIGNMENT_NOT_SAVED_MESSAGE,
            CREW_EQUAL_OR_HIGHER_PRIORITY_MESSAGE,
        )

        self._login_unit_staff()

        # Equal priority target task rejected (409, BR-016)
        equal_resp = self.client.post(
            self.equal_assign_url,
            data={
                "crew_id": str(self.crew.crew_id),
                "release_reason": "Attempting move to equal priority",
            },
            secure=True,
        )
        self.assertEqual(equal_resp.status_code, 409)
        self.assertIn(CREW_EQUAL_OR_HIGHER_PRIORITY_MESSAGE, equal_resp.content.decode("utf-8"))
        self.old_assignment.refresh_from_db()
        self.assertIsNone(self.old_assignment.released_at)

        # Atomic rollback when audit write fails
        with patch(
            "unit.services.AuditLogEntry.objects.create",
            side_effect=DatabaseError("simulated audit failure"),
        ):
            fail_resp = self.client.post(
                self.high_assign_url,
                data={
                    "crew_id": str(self.crew.crew_id),
                    "release_reason": "Urgent pipe burst",
                },
                secure=True,
            )
        self.assertEqual(fail_resp.status_code, 500)
        self.assertIn(ASSIGNMENT_NOT_SAVED_MESSAGE, fail_resp.content.decode("utf-8"))
        self.old_assignment.refresh_from_db()
        self.assertIsNone(self.old_assignment.released_at)
        self.assertEqual(self.old_assignment.release_reason, "")
        self.assertFalse(
            TaskAssignment.objects.filter(task=self.high_task, crew=self.crew).exists()
        )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitCrewBlockedAssignmentTC032Tests(TestCase):
    """TC-032: Block assigning OCCUPIED crew to lower/equal priority or duplicate same-task assignment (BR-016, CR-036)."""

    def setUp(self) -> None:
        cache.clear()
        self.staff_passcode = "UnitStaff#2026!"
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")
        self.unit_staff = UserAccount.objects.create(
            login_id="sup_tc032",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS standard request form.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="req_tc032",
            full_name="Prof. Elena Reyes",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )

        self.crew = CrewMember.objects.create(
            full_name="Carlo Villanueva",
            trade="Electrical",
            maintenance_level=3,
            status=CrewMember.Status.OCCUPIED,
            unit=self.unit,
        )

        self.current_req = ServiceRequest.objects.create(
            request_number="SR-2026-03201",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Main breaker panel inspection.",
            room_number="EB101",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.current_task = Task.objects.create(
            description="Main breaker panel repair",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("4000.00"),
            planned_start=date(2026, 12, 14),
            planned_end=date(2026, 12, 15),
            status=Task.Status.IN_PROGRESS,
            request=self.current_req,
        )
        self.current_assignment = TaskAssignment.objects.create(
            task=self.current_task,
            crew=self.crew,
        )

        self.lower_req = ServiceRequest.objects.create(
            request_number="SR-2026-03202",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Replace corridor bulb.",
            room_number="EB102",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.lower_task = Task.objects.create(
            description="Corridor light bulb replacement",
            urgency=Task.Urgency.NOT_URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=1,
            estimated_total_cost=Decimal("300.00"),
            planned_start=date(2026, 12, 14),
            planned_end=date(2026, 12, 15),
            status=Task.Status.PENDING,
            request=self.lower_req,
        )

        self.equal_req = ServiceRequest.objects.create(
            request_number="SR-2026-03203",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Urgent outlet rewiring in lab.",
            room_number="EB201",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.equal_task = Task.objects.create(
            description="Lab outlet rewiring",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("3500.00"),
            planned_start=date(2026, 12, 14),
            planned_end=date(2026, 12, 15),
            status=Task.Status.PENDING,
            request=self.equal_req,
        )

        self.login_url = reverse("core:login")
        self.current_assign_url = reverse(
            "unit:task_assign_crew",
            kwargs={"task_id": self.current_task.task_id},
        )
        self.lower_assign_url = reverse(
            "unit:task_assign_crew",
            kwargs={"task_id": self.lower_task.task_id},
        )
        self.equal_assign_url = reverse(
            "unit:task_assign_crew",
            kwargs={"task_id": self.equal_task.task_id},
        )

    def tearDown(self) -> None:
        cache.clear()

    def _login_unit_staff(self) -> None:
        resp = self.client.post(
            self.login_url,
            data={"login_id": self.unit_staff.login_id, "passcode": self.staff_passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def test_tc032_occupied_crew_blocked_from_lower_priority_task(self) -> None:
        self._login_unit_staff()

        for release_reason in ("", "Trying to pull to lower priority"):
            with self.subTest(release_reason=release_reason):
                resp = self.client.post(
                    self.lower_assign_url,
                    data={
                        "crew_id": str(self.crew.crew_id),
                        "release_reason": release_reason,
                    },
                    secure=True,
                )
                self.assertEqual(resp.status_code, 409)
                self.assertContains(
                    resp,
                    "Crew member is on a task of equal or higher priority.",
                    status_code=409,
                )

                self.current_assignment.refresh_from_db()
                self.assertIsNone(self.current_assignment.released_at)
                self.assertEqual(self.current_assignment.release_reason, "")
                self.assertFalse(
                    TaskAssignment.objects.filter(
                        task=self.lower_task,
                        crew=self.crew,
                    ).exists()
                )
                self.crew.refresh_from_db()
                self.assertEqual(self.crew.status, CrewMember.Status.OCCUPIED)
                self.assertEqual(AuditLogEntry.objects.count(), 0)

    def test_tc032_occupied_crew_blocked_from_equal_priority_task(self) -> None:
        self._login_unit_staff()

        for release_reason in ("", "Trying to pull to equal priority"):
            with self.subTest(release_reason=release_reason):
                resp = self.client.post(
                    self.equal_assign_url,
                    data={
                        "crew_id": str(self.crew.crew_id),
                        "release_reason": release_reason,
                    },
                    secure=True,
                )
                self.assertEqual(resp.status_code, 409)
                self.assertContains(
                    resp,
                    "Crew member is on a task of equal or higher priority.",
                    status_code=409,
                )

                self.current_assignment.refresh_from_db()
                self.assertIsNone(self.current_assignment.released_at)
                self.assertEqual(self.current_assignment.release_reason, "")
                self.assertFalse(
                    TaskAssignment.objects.filter(
                        task=self.equal_task,
                        crew=self.crew,
                    ).exists()
                )
                self.crew.refresh_from_db()
                self.assertEqual(self.crew.status, CrewMember.Status.OCCUPIED)
                self.assertEqual(AuditLogEntry.objects.count(), 0)

    def test_tc032_duplicate_assignment_to_same_task_rejected(self) -> None:
        self._login_unit_staff()

        for release_reason in ("", "Duplicate assignment attempt"):
            with self.subTest(release_reason=release_reason):
                resp = self.client.post(
                    self.current_assign_url,
                    data={
                        "crew_id": str(self.crew.crew_id),
                        "release_reason": release_reason,
                    },
                    secure=True,
                )
                self.assertEqual(resp.status_code, 409)
                self.assertContains(
                    resp,
                    "Already assigned to this task.",
                    status_code=409,
                )

                self.assertEqual(
                    TaskAssignment.objects.filter(
                        task=self.current_task,
                        crew=self.crew,
                        released_at__isnull=True,
                    ).count(),
                    1,
                )
                self.current_assignment.refresh_from_db()
                self.assertIsNone(self.current_assignment.released_at)
                self.assertEqual(AuditLogEntry.objects.count(), 0)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitTaskFinishCrewReleaseTC033Tests(TestCase):
    """TC-033: Marking a task Finished sets releasedAt and returns OCCUPIED crew to AVAILABLE while preserving manual UNAVAILABLE (FR-035, FR-033, DR-088)."""

    def setUp(self) -> None:
        cache.clear()
        self.staff_passcode = "UnitStaff#2026!"
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")
        self.unit_staff = UserAccount.objects.create(
            login_id="sup_tc033",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.other_staff = UserAccount.objects.create(
            login_id="sup_other_tc033",
            full_name="Engr. Clara Reyes",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS standard request form.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])

        self.other_unit = Unit.objects.create(
            name="Campus Security",
            budget_limit=Decimal("50000.00"),
            request_form_details="Security form.",
            supervisor=self.other_staff,
        )
        self.other_staff.unit = self.other_unit
        self.other_staff.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="req_tc033",
            full_name="Prof. Mario Santos",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )

        self.req = ServiceRequest.objects.create(
            request_number="SR-2026-03301",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Replace main laboratory sink valves.",
            room_number="EB105",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Replace laboratory sink valves",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("4500.00"),
            planned_start=date(2026, 12, 14),
            planned_end=date(2026, 12, 15),
            status=Task.Status.IN_PROGRESS,
            request=self.req,
        )

        self.crew_occupied_1 = CrewMember.objects.create(
            full_name="Lito Navarro",
            trade="Plumbing",
            maintenance_level=3,
            status=CrewMember.Status.OCCUPIED,
            unit=self.unit,
        )
        self.crew_occupied_2 = CrewMember.objects.create(
            full_name="Dante Cruz",
            trade="Plumbing",
            maintenance_level=2,
            status=CrewMember.Status.OCCUPIED,
            unit=self.unit,
        )
        self.crew_unavailable = CrewMember.objects.create(
            full_name="Rico Dela Cruz",
            trade="Plumbing",
            maintenance_level=2,
            status=CrewMember.Status.UNAVAILABLE,
            unit=self.unit,
        )

        self.assignment_1 = TaskAssignment.objects.create(
            task=self.task,
            crew=self.crew_occupied_1,
        )
        self.assignment_2 = TaskAssignment.objects.create(
            task=self.task,
            crew=self.crew_occupied_2,
        )

        self.login_url = reverse("core:login")
        self.dashboard_url = reverse("unit:dashboard")
        self.finish_url = reverse(
            "unit:task_finish",
            kwargs={"task_id": self.task.task_id},
        )

    def tearDown(self) -> None:
        cache.clear()

    def _login(self, user: UserAccount) -> None:
        resp = self.client.post(
            self.login_url,
            data={"login_id": user.login_id, "passcode": self.staff_passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def test_tc033_marking_task_finished_releases_occupied_crew_to_available_with_released_at(self) -> None:
        from unit.services import list_available_unit_crew

        self._login(self.unit_staff)

        resp = self.client.post(self.finish_url, secure=True)
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], self.dashboard_url)

        self.task.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.FINISHED)
        self.assertIsNotNone(self.task.actual_finish)

        for assignment in (self.assignment_1, self.assignment_2):
            assignment.refresh_from_db()
            self.assertIsNotNone(assignment.released_at)
            assert assignment.released_at is not None
            self.assertGreaterEqual(assignment.released_at, assignment.assigned_at)

        self.crew_occupied_1.refresh_from_db()
        self.crew_occupied_2.refresh_from_db()
        self.assertEqual(self.crew_occupied_1.status, CrewMember.Status.AVAILABLE)
        self.assertEqual(self.crew_occupied_2.status, CrewMember.Status.AVAILABLE)

        available_ids = set(
            list_available_unit_crew(self.unit_staff).values_list("crew_id", flat=True)
        )
        self.assertIn(self.crew_occupied_1.crew_id, available_ids)
        self.assertIn(self.crew_occupied_2.crew_id, available_ids)

        audit = AuditLogEntry.objects.get(
            action=AuditLogEntry.Action.STATUS_CHANGE,
            request=self.req,
            user=self.unit_staff,
        )
        self.assertEqual(audit.old_value, Task.Status.IN_PROGRESS)
        self.assertEqual(audit.new_value, Task.Status.FINISHED)

        self.assertTrue(
            Notification.objects.filter(
                user=self.requester,
                request=self.req,
                message__icontains="Finished",
            ).exists()
        )

    def test_tc033_manually_unavailable_crew_retains_unavailable_when_task_finished(self) -> None:
        from unit.services import list_available_unit_crew

        assignment_unavailable = TaskAssignment.objects.create(
            task=self.task,
            crew=self.crew_unavailable,
        )

        self._login(self.unit_staff)
        resp = self.client.post(self.finish_url, secure=True)
        self.assertEqual(resp.status_code, 302)

        assignment_unavailable.refresh_from_db()
        self.assertIsNotNone(assignment_unavailable.released_at)

        self.crew_occupied_1.refresh_from_db()
        self.crew_unavailable.refresh_from_db()
        self.assertEqual(self.crew_occupied_1.status, CrewMember.Status.AVAILABLE)
        self.assertEqual(self.crew_unavailable.status, CrewMember.Status.UNAVAILABLE)

        available_ids = set(
            list_available_unit_crew(self.unit_staff).values_list("crew_id", flat=True)
        )
        self.assertIn(self.crew_occupied_1.crew_id, available_ids)
        self.assertNotIn(self.crew_unavailable.crew_id, available_ids)

    def test_tc033_invalid_status_cross_unit_and_db_failure_rollback(self) -> None:
        from unit.services import TASK_FINISH_NOT_SAVED_MESSAGE

        # Cross-unit staff denied 403 + DENIED_ACCESS audit
        self._login(self.other_staff)
        cross_resp = self.client.post(self.finish_url, secure=True)
        self.assertEqual(cross_resp.status_code, 403)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.DENIED_ACCESS,
                user=self.other_staff,
            ).exists()
        )

        # Atomic rollback when audit write fails
        self.client.logout()
        self._login(self.unit_staff)
        with patch(
            "unit.services.AuditLogEntry.objects.create",
            side_effect=DatabaseError("simulated audit failure"),
        ):
            fail_resp = self.client.post(self.finish_url, secure=True)
        self.assertEqual(fail_resp.status_code, 500)
        self.assertIn(TASK_FINISH_NOT_SAVED_MESSAGE, fail_resp.content.decode("utf-8"))

        self.task.refresh_from_db()
        self.assignment_1.refresh_from_db()
        self.crew_occupied_1.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.IN_PROGRESS)
        self.assertIsNone(self.assignment_1.released_at)
        self.assertEqual(self.crew_occupied_1.status, CrewMember.Status.OCCUPIED)

        # Non-finishable statuses rejected with 409
        for non_finishable in (
            Task.Status.AWAITING_APPROVAL,
            Task.Status.FINISHED,
            Task.Status.CONFIRMED,
            Task.Status.DISCARDED,
        ):
            with self.subTest(status=non_finishable):
                self.task.status = non_finishable
                self.task.save(update_fields=["status"])
                resp = self.client.post(self.finish_url, secure=True)
                self.assertEqual(resp.status_code, 409)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitTaskStartTC034Tests(TestCase):
    """TC-034: Start Pending task -> In Progress with actualStart and overtime approval guard (FR-034, BR-015, DR-046, DR-048, FR-042)."""

    def setUp(self) -> None:
        cache.clear()
        self.staff_passcode = "UnitStaff#2026!"
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")
        self.unit_staff = UserAccount.objects.create(
            login_id="sup_tc034",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.other_staff = UserAccount.objects.create(
            login_id="sup_other_tc034",
            full_name="Engr. Clara Reyes",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS standard request form.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])

        self.other_unit = Unit.objects.create(
            name="Campus Security",
            budget_limit=Decimal("50000.00"),
            request_form_details="Security form.",
            supervisor=self.other_staff,
        )
        self.other_staff.unit = self.other_unit
        self.other_staff.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="req_tc034",
            full_name="Prof. Mario Santos",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )

        self.login_url = reverse("core:login")
        self.dashboard_url = reverse("unit:dashboard")
        self._req_counter = 1

    def tearDown(self) -> None:
        cache.clear()

    def _login(self, user: UserAccount) -> None:
        self.client.logout()
        resp = self.client.post(
            self.login_url,
            data={"login_id": user.login_id, "passcode": self.staff_passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def _create_task(
        self,
        *,
        status: str = Task.Status.PENDING,
        overtime_status: str = Task.OvertimeStatus.NOT_NEEDED,
    ) -> Task:
        req = ServiceRequest.objects.create(
            request_number=f"SR-2026-034{self._req_counter:02d}",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Repair laboratory drainage line.",
            room_number="EB106",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self._req_counter += 1
        return Task.objects.create(
            description="Repair laboratory drainage line",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("4000.00"),
            planned_start=date(2026, 12, 14),
            planned_end=date(2026, 12, 15),
            status=status,
            overtime_status=overtime_status,
            request=req,
        )

    def test_tc034_start_pending_task_with_not_needed_or_approved_overtime(self) -> None:
        self._login(self.unit_staff)

        for overtime_status in (
            Task.OvertimeStatus.NOT_NEEDED,
            Task.OvertimeStatus.APPROVED,
        ):
            with self.subTest(overtime_status=overtime_status):
                task = self._create_task(overtime_status=overtime_status)
                start_url = reverse(
                    "unit:task_start",
                    kwargs={"task_id": task.task_id},
                )
                resp = self.client.post(start_url, secure=True)
                self.assertEqual(resp.status_code, 302)
                self.assertEqual(resp["Location"], self.dashboard_url)

                task.refresh_from_db()
                self.assertEqual(task.status, Task.Status.IN_PROGRESS)
                self.assertIsNotNone(task.actual_start)
                assert task.actual_start is not None
                formatted = timezone.localtime(task.actual_start).strftime("%Y-%m-%d %H:%M")
                self.assertRegex(formatted, r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$")

                audit = AuditLogEntry.objects.get(
                    action=AuditLogEntry.Action.STATUS_CHANGE,
                    request=task.request,
                    user=self.unit_staff,
                )
                self.assertEqual(audit.old_value, Task.Status.PENDING)
                self.assertEqual(audit.new_value, Task.Status.IN_PROGRESS)
                self.assertIn(formatted, audit.reason)

    def test_tc034_overtime_awaiting_vpa_or_declined_refuses_start(self) -> None:
        self._login(self.unit_staff)

        for blocked_overtime in (
            Task.OvertimeStatus.AWAITING_VPA,
            Task.OvertimeStatus.DECLINED,
        ):
            with self.subTest(overtime_status=blocked_overtime):
                task = self._create_task(overtime_status=blocked_overtime)
                start_url = reverse(
                    "unit:task_start",
                    kwargs={"task_id": task.task_id},
                )
                resp = self.client.post(start_url, secure=True)
                self.assertEqual(resp.status_code, 409)
                self.assertEqual(resp.content.decode("utf-8"), "Overtime not approved.")

                task.refresh_from_db()
                self.assertEqual(task.status, Task.Status.PENDING)
                self.assertIsNone(task.actual_start)
                self.assertFalse(
                    AuditLogEntry.objects.filter(request=task.request).exists()
                )

    def test_tc034_non_pending_status_cross_unit_and_db_failure_rollback(self) -> None:
        from unit.services import TASK_START_NOT_SAVED_MESSAGE

        task = self._create_task()
        start_url = reverse("unit:task_start", kwargs={"task_id": task.task_id})

        # Cross-unit staff denied 403 + DENIED_ACCESS audit
        self._login(self.other_staff)
        cross_resp = self.client.post(start_url, secure=True)
        self.assertEqual(cross_resp.status_code, 403)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.DENIED_ACCESS,
                user=self.other_staff,
            ).exists()
        )

        # Atomic rollback when audit write fails
        self._login(self.unit_staff)
        with patch(
            "unit.services.AuditLogEntry.objects.create",
            side_effect=DatabaseError("simulated audit failure"),
        ):
            fail_resp = self.client.post(start_url, secure=True)
        self.assertEqual(fail_resp.status_code, 500)
        self.assertIn(TASK_START_NOT_SAVED_MESSAGE, fail_resp.content.decode("utf-8"))
        task.refresh_from_db()
        self.assertEqual(task.status, Task.Status.PENDING)
        self.assertIsNone(task.actual_start)

        # Non-Pending statuses rejected with 409
        for non_pending in (
            Task.Status.AWAITING_APPROVAL,
            Task.Status.IN_PROGRESS,
            Task.Status.FINISHED,
            Task.Status.CONFIRMED,
            Task.Status.DISCARDED,
        ):
            with self.subTest(status=non_pending):
                task.status = non_pending
                task.save(update_fields=["status"])
                resp = self.client.post(start_url, secure=True)
                self.assertEqual(resp.status_code, 409)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitTaskFinishDateTC035Tests(TestCase):
    """TC-035: Mark In Progress task Finished with actualFinish date validation, crew release, requester notification, and audit log (FR-035, DR-047, FR-033, FR-019, FR-042)."""

    def setUp(self) -> None:
        cache.clear()
        self.staff_passcode = "UnitStaff#2026!"
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")
        self.unit_staff = UserAccount.objects.create(
            login_id="sup_tc035",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS standard request form.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="req_tc035",
            full_name="Prof. Mario Santos",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )

        self.today = timezone.localdate()
        self.start_date = self.today - timedelta(days=2)
        self.actual_start_dt = timezone.now() - timedelta(days=2)

        self.crew = CrewMember.objects.create(
            full_name="Lito Navarro",
            trade="Plumbing",
            maintenance_level=3,
            status=CrewMember.Status.OCCUPIED,
            unit=self.unit,
        )

        self.login_url = reverse("core:login")
        self.dashboard_url = reverse("unit:dashboard")
        self._req_counter = 1

    def tearDown(self) -> None:
        cache.clear()

    def _login(self) -> None:
        self.client.logout()
        resp = self.client.post(
            self.login_url,
            data={"login_id": self.unit_staff.login_id, "passcode": self.staff_passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def _create_in_progress_task_with_crew(self) -> tuple[Task, TaskAssignment]:
        req = ServiceRequest.objects.create(
            request_number=f"SR-2026-035{self._req_counter:02d}",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Repair classroom water line.",
            room_number="EB107",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self._req_counter += 1
        task = Task.objects.create(
            description="Repair classroom water line",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("3500.00"),
            planned_start=self.start_date,
            planned_end=self.today,
            actual_start=self.actual_start_dt,
            status=Task.Status.IN_PROGRESS,
            request=req,
        )
        self.crew.status = CrewMember.Status.OCCUPIED
        self.crew.save(update_fields=["status"])
        assignment = TaskAssignment.objects.create(task=task, crew=self.crew)
        return task, assignment

    def test_tc035_finish_in_progress_task_with_valid_actual_finish_date(self) -> None:
        self._login()

        for valid_finish in (self.start_date, self.today):
            with self.subTest(actual_finish=valid_finish.isoformat()):
                task, assignment = self._create_in_progress_task_with_crew()
                finish_url = reverse(
                    "unit:task_finish",
                    kwargs={"task_id": task.task_id},
                )
                resp = self.client.post(
                    finish_url,
                    data={"actual_finish": valid_finish.isoformat()},
                    secure=True,
                )
                self.assertEqual(resp.status_code, 302)
                self.assertEqual(resp["Location"], self.dashboard_url)

                task.refresh_from_db()
                self.assertEqual(task.status, Task.Status.FINISHED)
                self.assertEqual(task.actual_finish, valid_finish)

                assignment.refresh_from_db()
                self.assertIsNotNone(assignment.released_at)
                self.crew.refresh_from_db()
                self.assertEqual(self.crew.status, CrewMember.Status.AVAILABLE)

                self.assertTrue(
                    Notification.objects.filter(
                        user=self.requester,
                        request=task.request,
                        message__icontains="Finished",
                    ).exists()
                )
                audit = AuditLogEntry.objects.get(
                    action=AuditLogEntry.Action.STATUS_CHANGE,
                    request=task.request,
                    user=self.unit_staff,
                )
                self.assertEqual(audit.old_value, Task.Status.IN_PROGRESS)
                self.assertEqual(audit.new_value, Task.Status.FINISHED)

    def test_tc035_actual_finish_before_actual_start_rejected_with_exact_message(self) -> None:
        self._login()
        task, assignment = self._create_in_progress_task_with_crew()
        finish_url = reverse("unit:task_finish", kwargs={"task_id": task.task_id})

        earlier_date = self.start_date - timedelta(days=1)
        resp = self.client.post(
            finish_url,
            data={"actual_finish": earlier_date.isoformat()},
            secure=True,
        )
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(
            resp.content.decode("utf-8"),
            "Finish date cannot be before the start date.",
        )

        task.refresh_from_db()
        self.assertEqual(task.status, Task.Status.IN_PROGRESS)
        self.assertIsNone(task.actual_finish)
        assignment.refresh_from_db()
        self.assertIsNone(assignment.released_at)
        self.crew.refresh_from_db()
        self.assertEqual(self.crew.status, CrewMember.Status.OCCUPIED)
        self.assertFalse(AuditLogEntry.objects.filter(request=task.request).exists())
        self.assertFalse(Notification.objects.filter(request=task.request).exists())

    def test_tc035_future_or_malformed_actual_finish_rejected(self) -> None:
        from unit.services import FINISH_DATE_IN_FUTURE_MESSAGE

        self._login()
        task, assignment = self._create_in_progress_task_with_crew()
        finish_url = reverse("unit:task_finish", kwargs={"task_id": task.task_id})

        future_date = self.today + timedelta(days=1)
        resp_future = self.client.post(
            finish_url,
            data={"actual_finish": future_date.isoformat()},
            secure=True,
        )
        self.assertEqual(resp_future.status_code, 400)
        self.assertEqual(resp_future.content.decode("utf-8"), FINISH_DATE_IN_FUTURE_MESSAGE)

        resp_bad = self.client.post(
            finish_url,
            data={"actual_finish": "12/14/2026"},
            secure=True,
        )
        self.assertEqual(resp_bad.status_code, 400)

        task.refresh_from_db()
        self.assertEqual(task.status, Task.Status.IN_PROGRESS)
        self.assertIsNone(task.actual_finish)
        assignment.refresh_from_db()
        self.assertIsNone(assignment.released_at)
        self.crew.refresh_from_db()
        self.assertEqual(self.crew.status, CrewMember.Status.OCCUPIED)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitTaskRescheduleTC036Tests(TestCase):
    """TC-036: Update task planned start/end dates with mandatory reason, audit log, and weekend overtime rules (FR-036, FR-006, DR-054, FR-042)."""

    def setUp(self) -> None:
        cache.clear()
        self.staff_passcode = "UnitStaff#2026!"
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")
        self.unit_staff = UserAccount.objects.create(
            login_id="sup_tc036",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.vpa = UserAccount.objects.create(
            login_id="vpa_tc036",
            full_name="Dr. Elena Mendoza",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS standard request form.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="req_tc036",
            full_name="Prof. Mario Santos",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )

        self.orig_start = date(2026, 12, 14)  # Monday
        self.orig_end = date(2026, 12, 15)    # Tuesday
        self.req = ServiceRequest.objects.create(
            request_number="SR-2026-03601",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Replace laboratory sink piping.",
            room_number="EB108",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Replace laboratory sink piping",
            urgency=Task.Urgency.NOT_URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=1,
            estimated_total_cost=Decimal("2500.00"),
            planned_start=self.orig_start,
            planned_end=self.orig_end,
            status=Task.Status.PENDING,
            request=self.req,
        )

        self.login_url = reverse("core:login")
        self.dashboard_url = reverse("unit:dashboard")
        self.reschedule_url = reverse(
            "unit:task_reschedule",
            kwargs={"task_id": self.task.task_id},
        )

    def tearDown(self) -> None:
        cache.clear()

    def _login(self) -> None:
        resp = self.client.post(
            self.login_url,
            data={"login_id": self.unit_staff.login_id, "passcode": self.staff_passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def test_tc036_reschedule_planned_dates_with_reason_saves_and_logs_audit(self) -> None:
        self._login()

        new_start = date(2026, 12, 16)  # Wednesday
        new_end = date(2026, 12, 18)    # Friday
        reason = "Supplier delivery of PVC fittings delayed by two days."

        resp = self.client.post(
            self.reschedule_url,
            data={
                "planned_start": new_start.isoformat(),
                "planned_end": new_end.isoformat(),
                "reason": reason,
            },
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], self.dashboard_url)

        self.task.refresh_from_db()
        self.assertEqual(self.task.planned_start, new_start)
        self.assertEqual(self.task.planned_end, new_end)

        audit = AuditLogEntry.objects.get(
            action=AuditLogEntry.Action.DATE_CHANGE,
            request=self.req,
            user=self.unit_staff,
        )
        self.assertIn(self.orig_start.isoformat(), audit.old_value)
        self.assertIn(self.orig_end.isoformat(), audit.old_value)
        self.assertIn(new_start.isoformat(), audit.new_value)
        self.assertIn(new_end.isoformat(), audit.new_value)
        self.assertEqual(audit.reason, reason)
        self.assertIsNotNone(audit.logged_at)

        # Exact 300-character reason boundary succeeds
        exact_300 = "D" * 300
        resp_300 = self.client.post(
            self.reschedule_url,
            data={
                "planned_start": new_start.isoformat(),
                "planned_end": new_start.isoformat(),
                "reason": exact_300,
            },
            secure=True,
        )
        self.assertEqual(resp_300.status_code, 302)
        self.task.refresh_from_db()
        self.assertEqual(self.task.planned_end, new_start)

    def test_tc036_empty_whitespace_and_overlong_reason_keep_old_dates_and_prompt(self) -> None:
        self._login()

        for empty_reason in ("", "   ", "\t\n"):
            with self.subTest(reason=repr(empty_reason)):
                resp = self.client.post(
                    self.reschedule_url,
                    data={
                        "planned_start": "2026-12-16",
                        "planned_end": "2026-12-17",
                        "reason": empty_reason,
                    },
                    secure=True,
                )
                self.assertEqual(resp.status_code, 400)
                self.assertContains(
                    resp,
                    "Please enter a reason for changing the planned dates.",
                    status_code=400,
                )
                self.task.refresh_from_db()
                self.assertEqual(self.task.planned_start, self.orig_start)
                self.assertEqual(self.task.planned_end, self.orig_end)
                self.assertEqual(AuditLogEntry.objects.count(), 0)

        # Over 300 characters rejected
        resp_long = self.client.post(
            self.reschedule_url,
            data={
                "planned_start": "2026-12-16",
                "planned_end": "2026-12-17",
                "reason": "D" * 301,
            },
            secure=True,
        )
        self.assertEqual(resp_long.status_code, 400)
        self.task.refresh_from_db()
        self.assertEqual(self.task.planned_start, self.orig_start)
        self.assertEqual(self.task.planned_end, self.orig_end)
        self.assertEqual(AuditLogEntry.objects.count(), 0)

    def test_tc036_invalid_date_order_weekend_overtime_and_atomic_rollback(self) -> None:
        self._login()

        # planned_end < planned_start rejected
        resp_order = self.client.post(
            self.reschedule_url,
            data={
                "planned_start": "2026-12-18",
                "planned_end": "2026-12-17",
                "reason": "Invalid reversed range",
            },
            secure=True,
        )
        self.assertEqual(resp_order.status_code, 400)
        self.task.refresh_from_db()
        self.assertEqual(self.task.planned_start, self.orig_start)
        self.assertEqual(self.task.planned_end, self.orig_end)
        self.assertEqual(AuditLogEntry.objects.count(), 0)

        # Atomic rollback on DB error during audit write
        with patch(
            "unit.services.AuditLogEntry.objects.create",
            side_effect=DatabaseError("simulated audit failure"),
        ):
            resp_fail = self.client.post(
                self.reschedule_url,
                data={
                    "planned_start": "2026-12-16",
                    "planned_end": "2026-12-17",
                    "reason": "Schedule shifted for room availability",
                },
                secure=True,
            )
        self.assertEqual(resp_fail.status_code, 500)
        self.task.refresh_from_db()
        self.assertEqual(self.task.planned_start, self.orig_start)
        self.assertEqual(self.task.planned_end, self.orig_end)

        # Rescheduling to a weekend preserves FR-006 overtime escalation
        weekend_start = date(2026, 12, 19)  # Saturday
        weekend_end = date(2026, 12, 20)    # Sunday
        resp_weekend = self.client.post(
            self.reschedule_url,
            data={
                "planned_start": weekend_start.isoformat(),
                "planned_end": weekend_end.isoformat(),
                "reason": "Classroom occupied weekdays; moved to weekend.",
            },
            secure=True,
        )
        self.assertEqual(resp_weekend.status_code, 302)
        self.task.refresh_from_db()
        self.assertEqual(self.task.planned_start, weekend_start)
        self.assertEqual(self.task.planned_end, weekend_end)
        self.assertEqual(self.task.overtime_status, Task.OvertimeStatus.AWAITING_VPA)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.DATE_CHANGE,
                request=self.req,
                user=self.unit_staff,
            ).exists()
        )
        self.assertTrue(
            Notification.objects.filter(
                user=self.vpa,
                request=self.req,
                message__icontains="overtime",
            ).exists()
        )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitPhoneEmergencyRequestTC043Tests(TestCase):
    """TC-043: Encode phone-in emergency request with callerName/callerDepartment, source=Phone, isEmergency=True, SR-YYYY-NNNNN ID, and SUBMITTED status (UC-02, BR-012, DR-026..DR-028, DR-065, DR-084)."""

    def setUp(self) -> None:
        cache.clear()
        self.staff_passcode = "UnitStaff#2026!"
        self.req_passcode = "Requester#2026!"
        self.vpa_passcode = "Vpa#2026!PhoneEmer20"

        self.office = Office.objects.create(name="Registrar Office")
        self.building = Building.objects.create(name="Administration Building")
        self.unit_staff = UserAccount.objects.create(
            login_id="sec_tc043",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS standard form.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="req_tc043",
            full_name="Prof. Mario Santos",
            passcode_hash=hash_passcode(self.req_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.vpa = UserAccount.objects.create(
            login_id="vpa_tc043",
            full_name="Dr. Elena Mendoza",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )

        self.login_url = reverse("core:login")
        self.dashboard_url = reverse("unit:dashboard")
        self.encode_url = reverse("unit:phone_request_encode")

    def tearDown(self) -> None:
        cache.clear()

    def _login(self, user: UserAccount, passcode: str) -> None:
        self.client.logout()
        resp = self.client.post(
            self.login_url,
            data={"login_id": user.login_id, "passcode": passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def test_tc043_encode_phone_emergency_request_with_caller_name_and_optional_requester(self) -> None:
        self._login(self.unit_staff, self.staff_passcode)

        # Dashboard shows "Encode Phone Request" action
        dash_resp = self.client.get(self.dashboard_url, secure=True)
        self.assertContains(dash_resp, "Encode Phone Request")

        # 1. With caller name, caller department, and linked registered requester (UC-02 3a1)
        resp_linked = self.client.post(
            self.encode_url,
            data={
                "caller_name": "Ms. Carla Mendoza",
                "caller_department": "Registrar Office",
                "requester_id": str(self.requester.user_id),
                "office_id": str(self.office.office_id),
                "building_id": str(self.building.building_id),
                "room_number": "101",
                "job_type": ServiceRequest.JobType.PLUMBING,
                "work_category": ServiceRequest.WorkCategory.REPAIR,
                "details": "Burst overhead water pipe flooding the records vault.",
            },
            secure=True,
        )
        self.assertEqual(resp_linked.status_code, 302)
        self.assertEqual(resp_linked["Location"], self.dashboard_url)

        created_linked = ServiceRequest.objects.get(caller_name="Ms. Carla Mendoza")
        self.assertEqual(created_linked.source, ServiceRequest.Source.PHONE)
        self.assertTrue(created_linked.is_emergency)
        self.assertEqual(created_linked.status, ServiceRequest.Status.SUBMITTED)
        self.assertRegex(created_linked.request_number, r"^SR-\d{4}-\d{5}$")
        self.assertEqual(created_linked.caller_department, "Registrar Office")
        self.assertEqual(created_linked.requester_id, self.requester.user_id)
        self.assertEqual(created_linked.unit_id, self.unit.unit_id)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.STATUS_CHANGE,
                request=created_linked,
                user=self.unit_staff,
                new_value=ServiceRequest.Status.SUBMITTED,
            ).exists()
        )

        # 2. Without linked requester account (optional)
        resp_unlinked = self.client.post(
            self.encode_url,
            data={
                "caller_name": "Guard On Duty",
                "caller_department": "Campus Security",
                "requester_id": "",
                "office_id": str(self.office.office_id),
                "building_id": str(self.building.building_id),
                "room_number": "Lobby",
                "job_type": ServiceRequest.JobType.CARPENTRY,
                "work_category": ServiceRequest.WorkCategory.REPAIR,
                "details": "Broken main entrance glass door latch requires urgent fix.",
            },
            secure=True,
        )
        self.assertEqual(resp_unlinked.status_code, 302)
        created_unlinked = ServiceRequest.objects.get(caller_name="Guard On Duty")
        self.assertEqual(created_unlinked.source, ServiceRequest.Source.PHONE)
        self.assertTrue(created_unlinked.is_emergency)
        self.assertEqual(created_unlinked.status, ServiceRequest.Status.SUBMITTED)
        self.assertEqual(created_unlinked.requester_id, self.unit_staff.user_id)

    def test_tc043_empty_caller_name_prompts_for_department_and_saves_under_department(self) -> None:
        self._login(self.unit_staff, self.staff_passcode)

        # Empty caller name AND empty caller department -> 400 prompt for callerDepartment
        resp_missing = self.client.post(
            self.encode_url,
            data={
                "caller_name": "",
                "caller_department": "   ",
                "office_id": str(self.office.office_id),
                "building_id": str(self.building.building_id),
                "room_number": "204",
                "job_type": ServiceRequest.JobType.PLUMBING,
                "work_category": ServiceRequest.WorkCategory.REPAIR,
                "details": "Major ceiling leak above main electrical room.",
            },
            secure=True,
        )
        self.assertEqual(resp_missing.status_code, 400)
        self.assertContains(
            resp_missing,
            "Please enter the caller&#x27;s department.",
            status_code=400,
        )
        self.assertEqual(ServiceRequest.objects.count(), 0)

        # Empty caller name WITH caller department -> saves cleanly under that department
        resp_ok = self.client.post(
            self.encode_url,
            data={
                "caller_name": "",
                "caller_department": "Accounting Office",
                "office_id": str(self.office.office_id),
                "building_id": str(self.building.building_id),
                "room_number": "204",
                "job_type": ServiceRequest.JobType.PLUMBING,
                "work_category": ServiceRequest.WorkCategory.REPAIR,
                "details": "Major ceiling leak above main electrical room.",
            },
            secure=True,
        )
        self.assertEqual(resp_ok.status_code, 302)
        saved = ServiceRequest.objects.get(caller_department="Accounting Office")
        self.assertEqual(saved.caller_name, "")
        self.assertEqual(saved.source, ServiceRequest.Source.PHONE)
        self.assertTrue(saved.is_emergency)
        self.assertEqual(saved.status, ServiceRequest.Status.SUBMITTED)
        self.assertRegex(saved.request_number, r"^SR-\d{4}-\d{5}$")

    def test_tc043_role_isolation_and_atomic_rollback(self) -> None:
        # VPA and Requester denied 403
        for user, pw in ((self.vpa, self.vpa_passcode), (self.requester, self.req_passcode)):
            with self.subTest(role=user.role):
                self._login(user, pw)
                self.assertEqual(self.client.get(self.encode_url, secure=True).status_code, 403)

        # Atomic rollback when audit write fails
        self._login(self.unit_staff, self.staff_passcode)
        with patch(
            "unit.services.AuditLogEntry.objects.create",
            side_effect=DatabaseError("simulated audit failure"),
        ):
            fail_resp = self.client.post(
                self.encode_url,
                data={
                    "caller_name": "Dr. Santos",
                    "caller_department": "Registrar Office",
                    "office_id": str(self.office.office_id),
                    "building_id": str(self.building.building_id),
                    "room_number": "102",
                    "job_type": ServiceRequest.JobType.PLUMBING,
                    "work_category": ServiceRequest.WorkCategory.REPAIR,
                    "details": "Emergency water main rupture in basement.",
                },
                secure=True,
            )
        self.assertEqual(fail_resp.status_code, 500)
        self.assertEqual(ServiceRequest.objects.count(), 0)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitTaskPriorityOverrideTC166Tests(TestCase):
    """TC-166: Manual priority level override (1..4) runs inside a single transaction with AuditLogEntry and rolls back on audit write failure (FR-044, BR-007, CR-040, FR-042)."""

    def setUp(self) -> None:
        cache.clear()
        self.staff_passcode = "UnitStaff#2026!"
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")
        self.unit_staff = UserAccount.objects.create(
            login_id="sup_tc166",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.other_staff = UserAccount.objects.create(
            login_id="sup_other_tc166",
            full_name="Engr. Clara Reyes",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS standard form.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])

        self.other_unit = Unit.objects.create(
            name="Campus Security",
            budget_limit=Decimal("50000.00"),
            request_form_details="Security form.",
            supervisor=self.other_staff,
        )
        self.other_staff.unit = self.other_unit
        self.other_staff.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="req_tc166",
            full_name="Prof. Mario Santos",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )

        self.req = ServiceRequest.objects.create(
            request_number="SR-2026-16601",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Repair laboratory main pipe valve.",
            room_number="EB112",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Repair laboratory main pipe valve",
            urgency=Task.Urgency.NOT_URGENT,
            cost_class=Task.CostClass.SIGNIFICANT,
            priority_level=2,
            estimated_total_cost=Decimal("5000.00"),
            planned_start=date(2026, 12, 14),
            planned_end=date(2026, 12, 15),
            status=Task.Status.PENDING,
            request=self.req,
        )

        self.login_url = reverse("core:login")
        self.dashboard_url = reverse("unit:dashboard")
        self.override_url = reverse(
            "unit:task_priority_override",
            kwargs={"task_id": self.task.task_id},
        )

    def tearDown(self) -> None:
        cache.clear()

    def _login(self, user: UserAccount) -> None:
        self.client.logout()
        resp = self.client.post(
            self.login_url,
            data={"login_id": user.login_id, "passcode": self.staff_passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def test_tc166_override_priority_saves_new_level_and_logs_audit(self) -> None:
        self._login(self.unit_staff)

        resp = self.client.post(
            self.override_url,
            data={
                "priority_level": "4",
                "reason": "Escalated due to water leak near electrical conduit.",
            },
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], self.dashboard_url)

        self.task.refresh_from_db()
        self.assertEqual(self.task.priority_level, 4)

        audit = AuditLogEntry.objects.get(
            action=AuditLogEntry.Action.PRIORITY_OVERRIDE,
            request=self.req,
            user=self.unit_staff,
        )
        self.assertEqual(audit.old_value, "Priority 2")
        self.assertEqual(audit.new_value, "Priority 4")
        self.assertEqual(
            audit.reason,
            "Escalated due to water leak near electrical conduit.",
        )
        self.assertIsNotNone(audit.logged_at)

    def test_tc166_audit_write_failure_rolls_back_override_and_retains_derived_priority(self) -> None:
        from unit.services import TASK_PRIORITY_OVERRIDE_NOT_SAVED_MESSAGE

        self._login(self.unit_staff)

        with patch(
            "unit.services.AuditLogEntry.objects.create",
            side_effect=DatabaseError("simulated audit write failure"),
        ):
            resp = self.client.post(
                self.override_url,
                data={"priority_level": "4", "reason": "Urgent operational judgment"},
                secure=True,
            )

        self.assertEqual(resp.status_code, 500)
        self.assertIn(TASK_PRIORITY_OVERRIDE_NOT_SAVED_MESSAGE, resp.content.decode("utf-8"))

        self.task.refresh_from_db()
        self.assertEqual(self.task.priority_level, 2)
        self.assertEqual(AuditLogEntry.objects.count(), 0)

    def test_tc166_invalid_level_closed_task_and_cross_unit_rejected(self) -> None:
        # Cross-unit staff denied 403 + DENIED_ACCESS
        self._login(self.other_staff)
        cross_resp = self.client.post(
            self.override_url,
            data={"priority_level": "3"},
            secure=True,
        )
        self.assertEqual(cross_resp.status_code, 403)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.DENIED_ACCESS,
                user=self.other_staff,
            ).exists()
        )

        # Out-of-range priority levels (0, 5) rejected with 400
        self._login(self.unit_staff)
        for bad_level in ("0", "5"):
            with self.subTest(priority_level=bad_level):
                resp = self.client.post(
                    self.override_url,
                    data={"priority_level": bad_level},
                    secure=True,
                )
                self.assertEqual(resp.status_code, 400)
                self.task.refresh_from_db()
                self.assertEqual(self.task.priority_level, 2)

        # Closed tasks rejected with 409
        for closed_status in (
            Task.Status.FINISHED,
            Task.Status.CONFIRMED,
            Task.Status.DISCARDED,
        ):
            with self.subTest(status=closed_status):
                self.task.status = closed_status
                self.task.save(update_fields=["status"])
                resp = self.client.post(
                    self.override_url,
                    data={"priority_level": "3"},
                    secure=True,
                )
                self.assertEqual(resp.status_code, 409)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class Phase4UnitHTMXOperationsTests(TestCase):
    """Phase 4: Verify Unit Staff HTMX operations, Overdue badge, Alpine previews, and crew preemption refresh."""

    def setUp(self) -> None:
        cache.clear()
        self.staff_passcode = "UnitStaff#2026!"
        self.req_passcode = "Requester#2026!"
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Uy Building")
        self.supervisor = UserAccount.objects.create(
            login_id="sup_p4",
            full_name="Engr. Ramon Dela Cruz",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS standard form.",
            supervisor=self.supervisor,
        )
        self.supervisor.unit = self.unit
        self.supervisor.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="req_p4",
            full_name="Prof. Liza Mendoza",
            passcode_hash=hash_passcode(self.req_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.req_submitted = ServiceRequest.objects.create(
            request_number="SR-2026-04001",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Fix broken drain valve in room 105.",
            room_number="105",
            status=ServiceRequest.Status.SUBMITTED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.req_task = ServiceRequest.objects.create(
            request_number="SR-2026-04002",
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Repair classroom door lock.",
            room_number="204",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        today = timezone.localdate()
        self.overdue_task = Task.objects.create(
            description="Repair classroom door lock",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.SIGNIFICANT,
            priority_level=4,
            estimated_total_cost=Decimal("1500.00"),
            planned_start=today - timedelta(days=4),
            planned_end=today - timedelta(days=1),
            status=Task.Status.PENDING,
            request=self.req_task,
        )
        login_resp = self.client.post(
            reverse("unit:login"),
            data={"login_id": self.supervisor.login_id, "passcode": self.staff_passcode},
            secure=True,
        )
        self.assertEqual(login_resp.status_code, 302)

    def tearDown(self) -> None:
        cache.clear()

    def test_dashboard_shows_overdue_badge_only_when_unfinished(self) -> None:
        dash_url = reverse("unit:dashboard")
        resp = self.client.get(dash_url, secure=True)
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "Overdue")

        self.overdue_task.status = Task.Status.FINISHED
        self.overdue_task.save(update_fields=["status"])
        resp_done = self.client.get(dash_url, secure=True)
        self.assertEqual(resp_done.status_code, 200)
        self.assertNotContains(resp_done, "Overdue")

    def test_htmx_task_start_finish_and_overtime_error(self) -> None:
        req_ot = ServiceRequest.objects.create(
            request_number="SR-2026-04003",
            job_type=ServiceRequest.JobType.REPAINTING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Weekend repainting request.",
            room_number="301",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        ot_task = Task.objects.create(
            description="Weekend repainting",
            urgency=Task.Urgency.NOT_URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=1,
            estimated_total_cost=Decimal("500.00"),
            planned_start=date(2026, 12, 19),
            planned_end=date(2026, 12, 20),
            status=Task.Status.PENDING,
            overtime_status=Task.OvertimeStatus.AWAITING_VPA,
            request=req_ot,
        )
        ot_start_url = reverse("unit:task_start", kwargs={"task_id": ot_task.task_id})
        plain_err = self.client.post(ot_start_url, secure=True)
        self.assertEqual(plain_err.status_code, 409)
        self.assertEqual(plain_err.content.decode("utf-8"), "Overtime not approved.")

        htmx_err = self.client.post(ot_start_url, headers={"HX-Request": "true"}, secure=True)
        self.assertEqual(htmx_err.status_code, 409)
        err_body = htmx_err.content.decode("utf-8")
        self.assertIn('id="prioritized-tasks"', err_body)
        self.assertIn('role="alert"', err_body)
        self.assertIn("Overtime not approved.", err_body)
        self.assertIn('hx-swap-oob="beforeend"', err_body)

        start_url = reverse("unit:task_start", kwargs={"task_id": self.overdue_task.task_id})
        htmx_start = self.client.post(start_url, headers={"HX-Request": "true"}, secure=True)
        self.assertEqual(htmx_start.status_code, 200)
        start_body = htmx_start.content.decode("utf-8")
        self.assertIn('id="prioritized-tasks"', start_body)
        self.assertIn("Mark Finished", start_body)
        self.assertIn('hx-swap-oob="beforeend"', start_body)
        self.assertNotIn("<!DOCTYPE html>", start_body)

        finish_url = reverse("unit:task_finish", kwargs={"task_id": self.overdue_task.task_id})
        htmx_finish = self.client.post(finish_url, headers={"HX-Request": "true"}, secure=True)
        self.assertEqual(htmx_finish.status_code, 200)
        finish_body = htmx_finish.content.decode("utf-8")
        self.assertIn('id="prioritized-tasks"', finish_body)
        self.assertIn("marked as Finished", finish_body)
        self.assertIn('hx-swap-oob="beforeend"', finish_body)
        self.assertNotIn("<!DOCTYPE html>", finish_body)

    def test_htmx_task_assign_crew_and_preemption_validation(self) -> None:
        avail_crew = CrewMember.objects.create(
            full_name="Pedro Garcia",
            trade=CrewMember.Trade.CARPENTRY,
            maintenance_level=3,
            status=CrewMember.Status.AVAILABLE,
            unit=self.unit,
        )
        occ_crew = CrewMember.objects.create(
            full_name="Juan Lopez",
            trade=CrewMember.Trade.GENERAL,
            maintenance_level=2,
            status=CrewMember.Status.OCCUPIED,
            unit=self.unit,
        )
        low_req = ServiceRequest.objects.create(
            request_number="SR-2026-04004",
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Minor hinge oil.",
            room_number="102",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        low_task = Task.objects.create(
            description="Minor hinge oil",
            urgency=Task.Urgency.NOT_URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=1,
            estimated_total_cost=Decimal("100.00"),
            planned_start=timezone.localdate(),
            planned_end=timezone.localdate(),
            status=Task.Status.IN_PROGRESS,
            request=low_req,
        )
        TaskAssignment.objects.create(task=low_task, crew=occ_crew)

        assign_url = reverse("unit:task_assign_crew", kwargs={"task_id": self.overdue_task.task_id})
        ok_assign = self.client.post(
            assign_url,
            data={"crew_id": str(avail_crew.crew_id)},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(ok_assign.status_code, 200)
        ok_body = ok_assign.content.decode("utf-8")
        self.assertIn('id="assignment-panels"', ok_body)
        self.assertIn("Pedro Garcia", ok_body)
        self.assertIn('hx-swap-oob="beforeend"', ok_body)
        self.assertNotIn("<!DOCTYPE html>", ok_body)

        bad_preempt = self.client.post(
            assign_url,
            data={"crew_id": str(occ_crew.crew_id), "release_reason": ""},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(bad_preempt.status_code, 400)
        bad_body = bad_preempt.content.decode("utf-8")
        self.assertIn('id="assignment-panels"', bad_body)
        self.assertIn('role="alert"', bad_body)

    def test_task_convert_renders_budget_limit_json_and_alpine_preview(self) -> None:
        convert_url = reverse("unit:task_convert", kwargs={"request_id": self.req_submitted.request_id})
        resp = self.client.get(convert_url, secure=True)
        self.assertEqual(resp.status_code, 200)
        body = resp.content.decode("utf-8")
        self.assertIn('id="unit-budget-limit"', body)
        self.assertIn("100000.0", body)
        self.assertIn("derivedPriority", body)
        self.assertIn("isOverBudget", body)
        self.assertIn("isWeekendStart", body)

