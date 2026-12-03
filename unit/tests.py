"""Unit tests for the Unit user-class application (IF-002)."""

from datetime import date, timedelta
from decimal import Decimal
from unittest.mock import patch

from django.core.cache import cache
from django.http import HttpResponse
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from core.auth import (
    ACCESS_DENIED_MESSAGE,
    SESSION_USER_ID_KEY,
    UNIT_STAFF_COOLDOWN_SECONDS,
    hash_passcode,
)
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
        self.assertLess(body.index("Earlier tied"), body.index("Later tied"))
        self.assertLess(body.index("Later tied"), body.index("Lower priority"))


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

    def test_unknown_and_incorrect_credentials_use_the_same_failure_message(self) -> None:
        unknown = self._submit_login("unknown_supervisor", self.passcode)
        with self.assertLogs("core.auth", level="WARNING") as auth_logs:
            incorrect = self._submit_login(self.supervisor.login_id, "WrongPasscode15")

        self.assertEqual(unknown.status_code, 401)
        self.assertEqual(incorrect.status_code, 401)
        self.assertEqual(unknown.context["error_message"], incorrect.context["error_message"])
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
                self.assertIn("Invalid supervisor ID or passcode", response.content.decode("utf-8"))

    def test_failed_attempt_enforces_five_second_cooldown_then_allows_login(self) -> None:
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
