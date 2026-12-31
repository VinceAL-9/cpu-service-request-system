"""Unit tests for the Unit Operations Interface (IF-013, SRS v3.1)."""

from datetime import datetime
from unittest.mock import patch
from zoneinfo import ZoneInfo

from django.core.cache import cache
from django.db import DatabaseError
from django.test import TestCase, override_settings
from django.urls import reverse

from core.auth import ACCESS_DENIED_MESSAGE, hash_passcode
from core.models import (
    AuditLogEntry,
    Building,
    CrewMember,
    EscalationLevel,
    Notification,
    Office,
    PriorityLevel,
    ServiceRequest,
    Task,
    TaskAssignment,
    Unit,
    UserAccount,
)

MANILA_TZ = ZoneInfo("Asia/Manila")


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitBaselineTests(TestCase):
    """Verify Unit v3.1 baseline login and dashboard render cleanly."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Unit#2026!Pass"
        self.staff = UserAccount.objects.create(
            login_id="UNIT-001",
            given_name="Ramon",
            family_name="Dela Cruz",
            passcode_hash=hash_passcode(self.passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS intake form.",
            supervisor=self.staff,
        )
        self.staff.unit = self.unit
        self.staff.save(update_fields=["unit"])

    def tearDown(self) -> None:
        cache.clear()

    def test_unit_login_and_dashboard_smoke(self) -> None:
        resp = self.client.post(
            reverse("unit:login"),
            data={"login_id": self.staff.login_id, "passcode": self.passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], reverse("unit:dashboard"))
        dash = self.client.get(reverse("unit:dashboard"), secure=True)
        self.assertEqual(dash.status_code, 200)
        self.assertIn("IF-013", dash.content.decode("utf-8"))


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitStaffLoginTC196Tests(TestCase):
    """TC-196 / FR-061: Unit staff login with Employee ID, dynamic passcodes, uniform error, and shared cooldown."""

    def setUp(self) -> None:
        cache.clear()
        self.staff_8 = UserAccount.objects.create(
            login_id="SUP-8",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hash_passcode("Abcd123!"),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Management Unit",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMU form.",
            supervisor=self.staff_8,
        )
        self.staff_8.unit = self.unit
        self.staff_8.save(update_fields=["unit"])

        self.staff_24 = UserAccount.objects.create(
            login_id="SUP-24",
            given_name="Lorna",
            family_name="Cruz",
            passcode_hash=hash_passcode("LongUnitPass#2026!Secure"),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            unit=self.unit,
        )
        self.inactive_staff = UserAccount.objects.create(
            login_id="SUP-INACT",
            given_name="Nilo",
            family_name="Santos",
            passcode_hash=hash_passcode("Inactive#2026!"),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=False,
            unit=self.unit,
        )
        self.unlinked_staff = UserAccount.objects.create(
            login_id="SUP-NOUNIT",
            given_name="Ben",
            family_name="Go",
            passcode_hash=hash_passcode("NoUnit#2026!"),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            unit=None,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_unit_login_page_has_no_15_char_restriction(self) -> None:
        resp = self.client.get(reverse("unit:login"), secure=True)
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode("utf-8")
        self.assertIn("Employee ID", html)
        self.assertNotIn("15-character", html)
        self.assertNotIn("Supervisor ID", html)

    def test_dynamic_passcodes_rotate_session_and_redirect(self) -> None:
        for account, passcode, url_name in (
            (self.staff_8, "Abcd123!", "unit:login"),
            (self.staff_24, "LongUnitPass#2026!Secure", "core:login"),
        ):
            with self.subTest(login_id=account.login_id, portal=url_name):
                self.client.logout()
                self.client.get(reverse(url_name), secure=True)
                before_key = self.client.session.session_key
                resp = self.client.post(
                    reverse(url_name),
                    data={"login_id": account.login_id, "passcode": passcode},
                    secure=True,
                )
                self.assertEqual(resp.status_code, 302)
                self.assertEqual(resp["Location"], reverse("unit:dashboard"))
                self.assertNotEqual(self.client.session.session_key, before_key)

    def test_invalid_inactive_unlinked_and_cross_portal_cooldown(self) -> None:
        # Unknown ID vs wrong passcode produce uniform message
        unknown = self.client.post(
            reverse("unit:login"),
            data={"login_id": "NO-SUCH-SUP", "passcode": "Wrong#Pass1"},
            secure=True,
        )
        self.assertEqual(unknown.status_code, 401)
        self.assertIn("Invalid employee ID or passcode.", unknown.content.decode("utf-8"))

        wrong = self.client.post(
            reverse("unit:login"),
            data={"login_id": self.staff_8.login_id, "passcode": "Wrong#Pass1"},
            secure=True,
        )
        self.assertEqual(wrong.status_code, 401)
        self.assertEqual(wrong.get("Retry-After"), "5")
        self.assertIn("Invalid employee ID or passcode.", wrong.content.decode("utf-8"))
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.staff_8,
                action=AuditLogEntry.Action.DENIED_ACCESS,
            ).exists()
        )

        # Shared /login/ cannot bypass unit staff 5s cooldown
        bypass_attempt = self.client.post(
            reverse("core:login"),
            data={"login_id": self.staff_8.login_id, "passcode": "Abcd123!"},
            secure=True,
        )
        self.assertEqual(bypass_attempt.status_code, 429)
        self.assertTrue(bypass_attempt.has_header("Retry-After"))

        # Reverse: fail on /login/ then retry on /unit/login/
        fail_shared = self.client.post(
            reverse("core:login"),
            data={"login_id": self.staff_24.login_id, "passcode": "Wrong#Pass1"},
            secure=True,
        )
        self.assertEqual(fail_shared.status_code, 401)
        blocked_unit = self.client.post(
            reverse("unit:login"),
            data={"login_id": self.staff_24.login_id, "passcode": "LongUnitPass#2026!Secure"},
            secure=True,
        )
        self.assertEqual(blocked_unit.status_code, 429)

        # Inactive and unlinked denied + audited
        for acct, pwd in (
            (self.inactive_staff, "Inactive#2026!"),
            (self.unlinked_staff, "NoUnit#2026!"),
        ):
            with self.subTest(login_id=acct.login_id):
                resp = self.client.post(
                    reverse("unit:login"),
                    data={"login_id": acct.login_id, "passcode": pwd},
                    secure=True,
                )
                self.assertEqual(resp.status_code, 401)
                self.assertTrue(
                    AuditLogEntry.objects.filter(
                        user=acct,
                        action=AuditLogEntry.Action.DENIED_ACCESS,
                    ).exists()
                )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitPhoneEmergencyRequestTC043Tests(TestCase):
    """TC-043 / FR-043: Phone-in emergency request encoding, optional caller name, required department, and rollback."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Nursing")
        self.building = Building.objects.create(name="Loreto D. Tupaz Building")
        self.passcode = "Unit#043!Pass"
        hashed = hash_passcode(self.passcode)
        self.staff = UserAccount.objects.create(
            login_id="SEC-043",
            given_name="Lorna",
            family_name="Cruz",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.staff,
        )
        self.staff.unit = self.unit
        self.staff.save(update_fields=["unit"])

        self.linked_requester = UserAccount.objects.create(
            login_id="REQ-043",
            given_name="Maria",
            family_name="Santos",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.director = UserAccount.objects.create(
            login_id="DIR-043",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.client.post(
            reverse("unit:login"),
            data={"login_id": self.staff.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_encode_phone_emergency_with_and_without_caller_name(self) -> None:
        # 1) Full submission with caller name + linked requester + optional hints
        resp1 = self.client.post(
            reverse("unit:phone_request_encode"),
            data={
                "caller_name": "Dean Maria Santos",
                "caller_department": "College of Nursing",
                "requester_id": self.linked_requester.user_id,
                "office_id": self.office.office_id,
                "building_id": self.building.building_id,
                "room_number": "105",
                "job_type": ServiceRequest.JobType.PLUMBING,
                "work_category": ServiceRequest.WorkCategory.REPAIR,
                "other_category_text": "",
                "details": "Burst main water supply pipe flooding hallway 105.",
            },
            secure=True,
        )
        self.assertEqual(resp1.status_code, 302)
        sr1 = ServiceRequest.objects.get(room_number="105")
        self.assertEqual(sr1.source, ServiceRequest.Source.PHONE)
        self.assertTrue(sr1.is_emergency)
        self.assertEqual(sr1.status, ServiceRequest.Status.SUBMITTED)
        self.assertTrue(sr1.request_number.startswith("SR-"))
        self.assertEqual(sr1.requester_id, self.linked_requester.user_id)
        self.assertEqual(sr1.unit_id, self.unit.unit_id)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.staff,
                request=sr1,
                action=AuditLogEntry.Action.STATUS_CHANGE,
                new_value=ServiceRequest.Status.SUBMITTED,
            ).exists()
        )

        # 2) Caller name left empty, caller_department provided, optional hints omitted -> saves cleanly
        resp2 = self.client.post(
            reverse("unit:phone_request_encode"),
            data={
                "caller_name": "",
                "caller_department": "University Library",
                "requester_id": "",
                "office_id": self.office.office_id,
                "building_id": self.building.building_id,
                "room_number": "202",
                "job_type": "",
                "work_category": "",
                "other_category_text": "",
                "details": "Smoke odor coming from panel board near reading area.",
            },
            secure=True,
        )
        self.assertEqual(resp2.status_code, 302)
        sr2 = ServiceRequest.objects.get(room_number="202")
        self.assertEqual(sr2.caller_name, "")
        self.assertEqual(sr2.caller_department, "University Library")
        self.assertTrue(sr2.is_emergency)

    def test_empty_caller_department_rejected_with_exact_prompt(self) -> None:
        resp = self.client.post(
            reverse("unit:phone_request_encode"),
            data={
                "caller_name": "Unknown Caller",
                "caller_department": "   ",
                "office_id": self.office.office_id,
                "building_id": self.building.building_id,
                "room_number": "301",
                "details": "Water leak from ceiling fixture in room 301.",
            },
            secure=True,
        )
        self.assertEqual(resp.status_code, 400)
        html = resp.content.decode("utf-8")
        self.assertIn("Please enter the caller&#x27;s department.", html)
        self.assertIn('aria-invalid="true"', html)
        self.assertEqual(ServiceRequest.objects.count(), 0)

    def test_audit_failure_rolls_back_and_non_unit_roles_forbidden(self) -> None:
        with patch("unit.services.AuditLogEntry.objects.create", side_effect=DatabaseError("audit fail")):
            resp = self.client.post(
                reverse("unit:phone_request_encode"),
                data={
                    "caller_name": "Staff",
                    "caller_department": "Registrar",
                    "office_id": self.office.office_id,
                    "building_id": self.building.building_id,
                    "room_number": "109",
                    "details": "Shattered glass entrance door needing urgent board-up.",
                },
                secure=True,
            )
        self.assertEqual(resp.status_code, 400)
        self.assertFalse(ServiceRequest.objects.filter(room_number="109").exists())

        # Non-unit role blocked with 403
        self.client.logout()
        self.client.post(
            reverse("director:login"),
            data={"login_id": self.director.login_id, "passcode": self.passcode},
            secure=True,
        )
        forbidden = self.client.get(reverse("unit:phone_request_encode"), secure=True)
        self.assertEqual(forbidden.status_code, 403)
        self.assertEqual(forbidden.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitDashboardFilteringTC197Tests(TestCase):
    """TC-197 / FR-062: Unit dashboard shows routed requests & active tasks while hiding DECLINED/DISCARDED."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Unit#197!Pass"
        hashed = hash_passcode(self.passcode)
        self.office = Office.objects.create(name="College of Education")
        self.building = Building.objects.create(name="Old Valentine Hall")
        self.requester = UserAccount.objects.create(
            login_id="REQ-197",
            given_name="Maria",
            family_name="Santos",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.staff_a = UserAccount.objects.create(
            login_id="SEC-197A",
            given_name="Lorna",
            family_name="Cruz",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_a = Unit.objects.create(
            name="FMS Unit A 197",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="Unit A guidance.",
            supervisor=self.staff_a,
        )
        self.staff_a.unit = self.unit_a
        self.staff_a.save(update_fields=["unit"])

        self.staff_b = UserAccount.objects.create(
            login_id="SEC-197B",
            given_name="Nilo",
            family_name="Gomez",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_b = Unit.objects.create(
            name="FMS Unit B 197",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="Unit B guidance.",
            supervisor=self.staff_b,
        )
        self.staff_b.unit = self.unit_b
        self.staff_b.save(update_fields=["unit"])

        self.client.post(
            reverse("unit:login"),
            data={"login_id": self.staff_a.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_empty_state_when_only_declined_and_discarded_records_exist(self) -> None:
        sr_declined = ServiceRequest.objects.create(
            request_number="SR-2026-19701",
            source=ServiceRequest.Source.WEB,
            room_number="101",
            details="Declined structural alteration request.",
            status=ServiceRequest.Status.DECLINED,
            decline_reason="Prohibited structural change.",
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit_a,
        )
        Task.objects.create(
            description="Discarded structural task.",
            priority_level=PriorityLevel.RED,
            planned_start=datetime(2026, 5, 6, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 6, 17, 0, tzinfo=MANILA_TZ),
            status=Task.Status.DISCARDED,
            request=sr_declined,
        )

        resp = self.client.get(reverse("unit:dashboard"), secure=True)
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode("utf-8")
        self.assertIn("No requests have been routed to your unit yet", html)
        self.assertIn("No tasks are assigned to your unit yet", html)
        self.assertNotIn("SR-2026-19701", html)
        self.assertNotIn("Discarded structural task.", html)
        self.assertNotIn("Budget limit", html)
        self.assertNotIn("budget_limit", html)
        # DB rows strictly preserved (NFR-016, BR-32)
        self.assertTrue(ServiceRequest.objects.filter(request_number="SR-2026-19701").exists())
        self.assertTrue(Task.objects.filter(request=sr_declined, status=Task.Status.DISCARDED).exists())

    def test_active_statuses_grouped_while_declined_discarded_and_cross_unit_excluded(self) -> None:
        sr_routed = ServiceRequest.objects.create(
            request_number="SR-2026-19711",
            source=ServiceRequest.Source.WEB,
            room_number="102",
            details="Routed electrical socket repair.",
            status=ServiceRequest.Status.ROUTED,
            triage_priority=PriorityLevel.ORANGE,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit_a,
        )
        sr_for_app = ServiceRequest.objects.create(
            request_number="SR-2026-19712",
            source=ServiceRequest.Source.WEB,
            room_number="103",
            details="For approval panel replacement.",
            status=ServiceRequest.Status.FOR_APPROVAL,
            escalation_level=EscalationLevel.DIRECTOR,
            escalation_reason="Needs Director clearance.",
            triage_priority=PriorityLevel.RED,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit_a,
        )
        Task.objects.create(
            description="Awaiting approval panel replacement task.",
            priority_level=PriorityLevel.RED,
            planned_start=datetime(2026, 5, 7, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 7, 12, 0, tzinfo=MANILA_TZ),
            status=Task.Status.AWAITING_APPROVAL,
            request=sr_for_app,
        )
        sr_proc = ServiceRequest.objects.create(
            request_number="SR-2026-19713",
            source=ServiceRequest.Source.WEB,
            room_number="104",
            details="Processed faucet replacement.",
            status=ServiceRequest.Status.PROCESSED,
            triage_priority=PriorityLevel.YELLOW,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit_a,
        )
        Task.objects.create(
            description="Pending faucet replacement task.",
            priority_level=PriorityLevel.YELLOW,
            planned_start=datetime(2026, 5, 8, 9, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 8, 11, 0, tzinfo=MANILA_TZ),
            status=Task.Status.PENDING,
            request=sr_proc,
        )
        # Declined/Discarded in same unit + active in Unit B -> both excluded
        sr_dec = ServiceRequest.objects.create(
            request_number="SR-2026-19714",
            source=ServiceRequest.Source.WEB,
            room_number="105",
            details="Declined item in Unit A.",
            status=ServiceRequest.Status.DECLINED,
            decline_reason="Out of scope.",
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit_a,
        )
        Task.objects.create(
            description="Discarded task in Unit A.",
            priority_level=PriorityLevel.RED,
            planned_start=datetime(2026, 5, 8, 9, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 8, 10, 0, tzinfo=MANILA_TZ),
            status=Task.Status.DISCARDED,
            request=sr_dec,
        )
        ServiceRequest.objects.create(
            request_number="SR-2026-19799",
            source=ServiceRequest.Source.WEB,
            room_number="299",
            details="Other unit routed request.",
            status=ServiceRequest.Status.ROUTED,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit_b,
        )

        resp = self.client.get(reverse("unit:dashboard"), secure=True)
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode("utf-8")
        self.assertIn(sr_routed.request_number, html)
        self.assertIn("SR-2026-19712", html)
        self.assertIn("SR-2026-19713", html)
        self.assertIn("Awaiting approval panel replacement task.", html)
        self.assertIn("Pending faucet replacement task.", html)
        self.assertIn("UTC+08:00", html)
        self.assertNotIn("SR-2026-19714", html)
        self.assertNotIn("Discarded task in Unit A.", html)
        self.assertNotIn("SR-2026-19799", html)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class LayeredPrioritySortingTC208Tests(TestCase):
    """TC-208 / FR-073: Layered SLA priority sorting (Red > Orange > Yellow > Blue) + targetCompletion/plannedStart tie-breaking."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Unit#208!Pass"
        hashed = hash_passcode(self.passcode)
        self.office = Office.objects.create(name="College of Arts and Sciences")
        self.building = Building.objects.create(name="Roblee Science Hall")
        self.requester = UserAccount.objects.create(
            login_id="REQ-208",
            given_name="Carlo",
            family_name="Reyes",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.staff = UserAccount.objects.create(
            login_id="SUP-208",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS SLA Sorting Unit",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS sorting form.",
            supervisor=self.staff,
        )
        self.staff.unit = self.unit
        self.staff.save(update_fields=["unit"])
        self.client.post(
            reverse("unit:login"),
            data={"login_id": self.staff.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def _make_task(
        self,
        num: str,
        desc: str,
        priority: str,
        target_dt: datetime | None,
        start_dt: datetime,
    ) -> Task:
        sr = ServiceRequest.objects.create(
            request_number=num,
            source=ServiceRequest.Source.WEB,
            room_number="101",
            details=f"Request details for {desc}.",
            status=ServiceRequest.Status.PROCESSED,
            triage_priority=priority,
            target_completion_at=target_dt,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit,
        )
        return Task.objects.create(
            description=desc,
            priority_level=priority,
            planned_start=start_dt,
            planned_end=datetime(2026, 6, 30, 17, 0, tzinfo=MANILA_TZ),
            status=Task.Status.PENDING,
            request=sr,
        )

    def test_strict_red_orange_yellow_blue_order_and_tie_breakers(self) -> None:
        from unit.services import list_unit_tasks

        t_blue = self._make_task(
            "SR-2026-20801",
            "Blue project task",
            PriorityLevel.BLUE,
            datetime(2026, 5, 2, 17, 0, tzinfo=MANILA_TZ),
            datetime(2026, 5, 2, 8, 0, tzinfo=MANILA_TZ),
        )
        t_yellow = self._make_task(
            "SR-2026-20802",
            "Yellow routine task",
            PriorityLevel.YELLOW,
            datetime(2026, 5, 10, 17, 0, tzinfo=MANILA_TZ),
            datetime(2026, 5, 4, 8, 0, tzinfo=MANILA_TZ),
        )
        t_orange_late_target = self._make_task(
            "SR-2026-20803",
            "Orange later target",
            PriorityLevel.ORANGE,
            datetime(2026, 5, 9, 17, 0, tzinfo=MANILA_TZ),
            datetime(2026, 5, 3, 8, 0, tzinfo=MANILA_TZ),
        )
        t_orange_early_target = self._make_task(
            "SR-2026-20804",
            "Orange earlier target",
            PriorityLevel.ORANGE,
            datetime(2026, 5, 7, 17, 0, tzinfo=MANILA_TZ),
            datetime(2026, 5, 5, 8, 0, tzinfo=MANILA_TZ),
        )
        t_red_later_start = self._make_task(
            "SR-2026-20805",
            "Red same target later start",
            PriorityLevel.RED,
            datetime(2026, 5, 5, 17, 0, tzinfo=MANILA_TZ),
            datetime(2026, 5, 4, 13, 0, tzinfo=MANILA_TZ),
        )
        t_red_earlier_start = self._make_task(
            "SR-2026-20806",
            "Red same target earlier start",
            PriorityLevel.RED,
            datetime(2026, 5, 5, 17, 0, tzinfo=MANILA_TZ),
            datetime(2026, 5, 4, 8, 0, tzinfo=MANILA_TZ),
        )

        ordered = list(list_unit_tasks(self.staff))
        self.assertEqual(
            [t.task_id for t in ordered],
            [
                t_red_earlier_start.task_id,
                t_red_later_start.task_id,
                t_orange_early_target.task_id,
                t_orange_late_target.task_id,
                t_yellow.task_id,
                t_blue.task_id,
            ],
        )

        resp = self.client.get(reverse("unit:dashboard"), secure=True)
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode("utf-8")
        self.assertIn("Red · 1–2 days", html)
        self.assertIn("Orange · 3–5 days", html)
        self.assertIn("Yellow · 6–10 days", html)
        self.assertIn("Blue · Project", html)
        self.assertLess(html.index("Red same target earlier start"), html.index("Orange earlier target"))
        self.assertLess(html.index("Orange earlier target"), html.index("Yellow routine task"))
        self.assertLess(html.index("Yellow routine task"), html.index("Blue project task"))


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class TaskConversionTC198Tests(TestCase):
    """TC-198 / FR-063: Convert Routed request to simplified Pending Task (UTC+08:00, strict 1:1, no financial/overtime fields)."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Unit#198!Pass"
        hashed = hash_passcode(self.passcode)
        self.office = Office.objects.create(name="College of Business and Accountancy")
        self.building = Building.objects.create(name="Franklin Hall")
        self.requester = UserAccount.objects.create(
            login_id="REQ-198",
            given_name="Elena",
            family_name="Villar",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.staff_a = UserAccount.objects.create(
            login_id="SEC-198A",
            given_name="Lorna",
            family_name="Cruz",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_a = Unit.objects.create(
            name="FMS Unit A 198",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="Unit A guidance.",
            supervisor=self.staff_a,
        )
        self.staff_a.unit = self.unit_a
        self.staff_a.save(update_fields=["unit"])

        self.staff_b = UserAccount.objects.create(
            login_id="SEC-198B",
            given_name="Nilo",
            family_name="Gomez",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_b = Unit.objects.create(
            name="FMS Unit B 198",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="Unit B guidance.",
            supervisor=self.staff_b,
        )
        self.staff_b.unit = self.unit_b
        self.staff_b.save(update_fields=["unit"])

        self.sr_routed = ServiceRequest.objects.create(
            request_number="SR-2026-19801",
            source=ServiceRequest.Source.WEB,
            room_number="205",
            details="Leaking P-trap assembly under faculty pantry sink.",
            status=ServiceRequest.Status.ROUTED,
            triage_category=ServiceRequest.Category.PLUMBING_SANITARY,
            triage_priority=PriorityLevel.ORANGE,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit_a,
        )
        self.sr_other_unit = ServiceRequest.objects.create(
            request_number="SR-2026-19899",
            source=ServiceRequest.Source.WEB,
            room_number="401",
            details="Other unit routed request.",
            status=ServiceRequest.Status.ROUTED,
            triage_priority=PriorityLevel.YELLOW,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit_b,
        )
        self.client.post(
            reverse("unit:login"),
            data={"login_id": self.staff_a.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_get_form_inherits_triage_priority_and_omits_deprecated_cost_urgency_overtime_fields(self) -> None:
        url = reverse("unit:task_convert", kwargs={"request_id": self.sr_routed.request_id})
        resp = self.client.get(url, secure=True)
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode("utf-8")
        self.assertEqual(resp.context["form"].initial["priority_level"], PriorityLevel.ORANGE)
        for retired_field in ("urgency", "cost_class", "estimated_total_cost", "materials", "overtime"):
            self.assertNotIn(f'name="{retired_field}"', html)

    def test_planned_end_before_start_rejected_with_exact_error_message(self) -> None:
        url = reverse("unit:task_convert", kwargs={"request_id": self.sr_routed.request_id})
        resp = self.client.post(
            url,
            data={
                "description": "Replace damaged PVC P-trap and compression washers.",
                "priority_level": PriorityLevel.ORANGE,
                "planned_start": "2026-05-09T14:00",
                "planned_end": "2026-05-09T09:00",
            },
            secure=True,
        )
        self.assertEqual(resp.status_code, 400)
        html = resp.content.decode("utf-8")
        self.assertIn("Planned end cannot be before planned start.", html)
        self.assertIn('aria-invalid="true"', html)
        self.assertEqual(Task.objects.count(), 0)
        self.sr_routed.refresh_from_db()
        self.assertEqual(self.sr_routed.status, ServiceRequest.Status.ROUTED)

    def test_valid_conversion_weekend_dates_stay_pending_strict_1_to_1_idor_and_audit_rollback(self) -> None:
        url = reverse("unit:task_convert", kwargs={"request_id": self.sr_routed.request_id})

        # Simulated audit write failure rolls back task creation
        with patch("unit.services.AuditLogEntry.objects.create", side_effect=DatabaseError("audit down")):
            fail = self.client.post(
                url,
                data={
                    "description": "Should roll back on audit failure.",
                    "priority_level": PriorityLevel.ORANGE,
                    "planned_start": "2026-05-09T08:00",
                    "planned_end": "2026-05-09T12:00",
                },
                secure=True,
            )
        self.assertEqual(fail.status_code, 500)
        self.assertEqual(Task.objects.count(), 0)
        self.sr_routed.refresh_from_db()
        self.assertEqual(self.sr_routed.status, ServiceRequest.Status.ROUTED)

        # Valid conversion on Saturday 2026-05-09 stays Pending (no weekend overtime auto-escalation per CON-12)
        ok = self.client.post(
            url,
            data={
                "description": "Replace damaged PVC P-trap and test for leaks.",
                "priority_level": PriorityLevel.ORANGE,
                "planned_start": "2026-05-09T08:30",
                "planned_end": "2026-05-09T11:30",
            },
            secure=True,
        )
        self.assertEqual(ok.status_code, 302)
        self.assertEqual(ok["Location"], reverse("unit:dashboard"))
        task = Task.objects.get(request=self.sr_routed)
        self.assertEqual(task.status, Task.Status.PENDING)
        self.assertEqual(task.escalation_level, EscalationLevel.NONE)
        self.assertEqual(task.priority_level, PriorityLevel.ORANGE)
        self.assertEqual(task.priority_rank, 3)
        self.assertEqual(task.planned_start.astimezone(MANILA_TZ).hour, 8)
        self.assertEqual(task.planned_start.astimezone(MANILA_TZ).minute, 30)
        self.sr_routed.refresh_from_db()
        self.assertEqual(self.sr_routed.status, ServiceRequest.Status.PROCESSED)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.staff_a,
                request=self.sr_routed,
                action=AuditLogEntry.Action.STATUS_CHANGE,
            ).exists()
        )

        # Duplicate 1:1 conversion attempt returns 409
        dup = self.client.post(
            url,
            data={
                "description": "Second duplicate task.",
                "priority_level": PriorityLevel.RED,
                "planned_start": "2026-05-10T08:00",
                "planned_end": "2026-05-10T10:00",
            },
            secure=True,
        )
        self.assertEqual(dup.status_code, 409)
        self.assertEqual(Task.objects.filter(request=self.sr_routed).count(), 1)

        # Cross-unit IDOR attempt returns 403 and logs Denied access (NFR-018)
        other_url = reverse("unit:task_convert", kwargs={"request_id": self.sr_other_unit.request_id})
        forbidden = self.client.get(other_url, secure=True)
        self.assertEqual(forbidden.status_code, 403)
        self.assertEqual(forbidden.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.staff_a,
                action=AuditLogEntry.Action.DENIED_ACCESS,
            ).exists()
        )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitCrewOnLeaveGuardTC200Tests(TestCase):
    """TC-200 / FR-065: Exclude On Leave crew from assignment lists and reject assignment with HTTP 409 'Crew member is on leave.'."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Unit#200!Pass"
        hashed = hash_passcode(self.passcode)
        self.office = Office.objects.create(name="College of Law")
        self.building = Building.objects.create(name="New Valentine Hall")
        self.requester = UserAccount.objects.create(
            login_id="REQ-200",
            given_name="Carlo",
            family_name="Diaz",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.staff = UserAccount.objects.create(
            login_id="SUP-200",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS On Leave Guard Unit",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.staff,
        )
        self.staff.unit = self.unit
        self.staff.save(update_fields=["unit"])

        self.crew_avail = CrewMember.objects.create(
            given_name="Mario",
            family_name="Lopez",
            maintenance_level=3,
            status=CrewMember.Status.AVAILABLE,
            unit=self.unit,
        )
        self.crew_leave = CrewMember.objects.create(
            given_name="Nestor",
            family_name="Garcia",
            maintenance_level=2,
            status=CrewMember.Status.ON_LEAVE,
            unit=self.unit,
        )
        self.sr = ServiceRequest.objects.create(
            request_number="SR-2026-20001",
            source=ServiceRequest.Source.WEB,
            room_number="104",
            details="Replace broken fluorescent ballast in moot court.",
            status=ServiceRequest.Status.PROCESSED,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Install LED retrofit tube fixture.",
            priority_level=PriorityLevel.YELLOW,
            planned_start=datetime(2026, 5, 12, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 12, 11, 0, tzinfo=MANILA_TZ),
            status=Task.Status.PENDING,
            request=self.sr,
        )
        self.client.post(
            reverse("unit:login"),
            data={"login_id": self.staff.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_on_leave_excluded_from_pool_and_direct_post_rejected_with_409_exact_message(self) -> None:
        from unit.services import list_available_unit_crew

        available_ids = [c.crew_id for c in list_available_unit_crew(self.staff)]
        self.assertEqual(available_ids, [self.crew_avail.crew_id])

        assign_url = reverse("unit:task_assign_crew", kwargs={"task_id": self.task.task_id})
        get_html = self.client.get(assign_url, secure=True).content.decode("utf-8")
        self.assertIn("Mario Lopez", get_html)
        self.assertNotIn("Nestor Garcia", get_html)

        resp = self.client.post(
            assign_url,
            data={"crew_id": self.crew_leave.crew_id},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(resp.status_code, 409)
        self.assertIn("Crew member is on leave.", resp.content.decode("utf-8"))
        self.assertEqual(TaskAssignment.objects.count(), 0)
        self.crew_leave.refresh_from_db()
        self.assertEqual(self.crew_leave.status, CrewMember.Status.ON_LEAVE)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class ManualTaskEscalationTC199Tests(TestCase):
    """TC-199 / FR-064: Manual escalation of converted Pending task to Unit Director + exact forwarding failure semantics."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Unit#199!Pass"
        hashed = hash_passcode(self.passcode)
        self.director_1 = UserAccount.objects.create(
            login_id="DIR-199A",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.director_2 = UserAccount.objects.create(
            login_id="DIR-199B",
            given_name="Rosa",
            family_name="Santos",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.staff_a = UserAccount.objects.create(
            login_id="SEC-199A",
            given_name="Lorna",
            family_name="Cruz",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_a = Unit.objects.create(
            name="FMS Unit A 199",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="Unit A guidance.",
            supervisor=self.staff_a,
        )
        self.staff_a.unit = self.unit_a
        self.staff_a.save(update_fields=["unit"])

        self.staff_b = UserAccount.objects.create(
            login_id="SEC-199B",
            given_name="Nilo",
            family_name="Gomez",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_b = Unit.objects.create(
            name="FMS Unit B 199",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="Unit B guidance.",
            supervisor=self.staff_b,
        )
        self.staff_b.unit = self.unit_b
        self.staff_b.save(update_fields=["unit"])

        self.office = Office.objects.create(name="College of Nursing")
        self.building = Building.objects.create(name="Loreto D. Tupaz Building")
        self.requester = UserAccount.objects.create(
            login_id="REQ-199",
            given_name="Ana",
            family_name="Lim",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.sr = ServiceRequest.objects.create(
            request_number="SR-2026-19901",
            source=ServiceRequest.Source.WEB,
            room_number="204",
            details="Main corridor sub-panel replacement affecting clinical simulation rooms.",
            status=ServiceRequest.Status.PROCESSED,
            triage_category=ServiceRequest.Category.ELECTRICAL,
            triage_priority=PriorityLevel.RED,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit_a,
        )
        self.task = Task.objects.create(
            description="Replace 60A corridor sub-panel during scheduled outage.",
            priority_level=PriorityLevel.RED,
            planned_start=datetime(2026, 5, 11, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 11, 12, 0, tzinfo=MANILA_TZ),
            status=Task.Status.PENDING,
            request=self.sr,
        )
        self.sr_other = ServiceRequest.objects.create(
            request_number="SR-2026-19999",
            source=ServiceRequest.Source.WEB,
            room_number="301",
            details="Other unit task request.",
            status=ServiceRequest.Status.PROCESSED,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit_b,
        )
        self.task_other = Task.objects.create(
            description="Other unit pending task.",
            priority_level=PriorityLevel.YELLOW,
            planned_start=datetime(2026, 5, 11, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 11, 12, 0, tzinfo=MANILA_TZ),
            status=Task.Status.PENDING,
            request=self.sr_other,
        )
        self.client.post(
            reverse("unit:login"),
            data={"login_id": self.staff_a.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_empty_or_oversized_escalation_reason_rejected_with_400(self) -> None:
        url = reverse("unit:task_escalate", kwargs={"task_id": self.task.task_id})
        get_resp = self.client.get(url, secure=True)
        self.assertEqual(get_resp.status_code, 200)

        for bad_reason in ("", "   ", "e" * 501):
            with self.subTest(reason_len=len(bad_reason)):
                resp = self.client.post(url, data={"escalation_reason": bad_reason}, secure=True)
                self.assertEqual(resp.status_code, 400)
                self.assertIn('aria-invalid="true"', resp.content.decode("utf-8"))
                self.task.refresh_from_db()
                self.sr.refresh_from_db()
                self.assertEqual(self.task.status, Task.Status.PENDING)
                self.assertEqual(self.sr.status, ServiceRequest.Status.PROCESSED)
                self.assertEqual(Notification.objects.count(), 0)

    def test_valid_escalation_updates_statuses_audits_notifies_directors_and_blocks_re_escalation_or_idor(self) -> None:
        url = reverse("unit:task_escalate", kwargs={"task_id": self.task.task_id})
        reason = "Requires Director sign-off for 4-hour clinical lab power shutdown."
        resp = self.client.post(url, data={"escalation_reason": reason}, secure=True)
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], reverse("unit:dashboard"))

        self.task.refresh_from_db()
        self.sr.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.AWAITING_APPROVAL)
        self.assertEqual(self.task.escalation_level, EscalationLevel.DIRECTOR)
        self.assertEqual(self.task.escalation_reason, reason)
        self.assertEqual(self.sr.status, ServiceRequest.Status.FOR_APPROVAL)
        self.assertEqual(self.sr.escalation_level, EscalationLevel.DIRECTOR)
        self.assertEqual(self.sr.escalation_reason, reason)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.staff_a,
                request=self.sr,
                action=AuditLogEntry.Action.MANUAL_ESCALATION,
                reason=reason,
            ).exists()
        )
        self.assertTrue(Notification.objects.filter(user=self.director_1, request=self.sr).exists())
        self.assertTrue(Notification.objects.filter(user=self.director_2, request=self.sr).exists())

        # Re-escalating a non-Pending task returns 409
        again = self.client.post(url, data={"escalation_reason": "Second attempt"}, secure=True)
        self.assertEqual(again.status_code, 409)

        # Cross-unit IDOR returns 403
        other_url = reverse("unit:task_escalate", kwargs={"task_id": self.task_other.task_id})
        forbidden = self.client.post(other_url, data={"escalation_reason": "Unauthorized"}, secure=True)
        self.assertEqual(forbidden.status_code, 403)

    def test_forwarding_database_error_keeps_awaiting_approval_logs_failure_and_shows_exact_message(self) -> None:
        url = reverse("unit:task_escalate", kwargs={"task_id": self.task.task_id})
        reason = "Requires Director sign-off before shutting off riser valve."

        # 1) Primary audit write failure rolls back atomically keeping Pending (FR-075)
        with patch("unit.services.AuditLogEntry.objects.create", side_effect=DatabaseError("audit down")):
            primary_fail = self.client.post(url, data={"escalation_reason": reason}, secure=True)
        self.assertEqual(primary_fail.status_code, 500)
        self.task.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.PENDING)

        # 2) Forwarding/notification DatabaseError keeps task Awaiting Approval, logs failure, and shows exact string
        with patch("unit.services.Notification.objects.create", side_effect=DatabaseError("notif db down")):
            fwd_fail = self.client.post(url, data={"escalation_reason": reason}, secure=True)
        self.assertEqual(fwd_fail.status_code, 500)
        html = fwd_fail.content.decode("utf-8")
        self.assertIn("Not sent to Director. Try again", html)
        self.task.refresh_from_db()
        self.sr.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.AWAITING_APPROVAL)
        self.assertEqual(self.task.escalation_level, EscalationLevel.DIRECTOR)
        self.assertEqual(self.sr.status, ServiceRequest.Status.FOR_APPROVAL)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.staff_a,
                request=self.sr,
                action=AuditLogEntry.Action.MANUAL_ESCALATION,
                reason="Not sent to Director. Try again",
            ).exists()
        )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitTaskRescheduleTC207Tests(TestCase):
    """TC-207 / FR-072: Reschedule task planned start/end date-times (UTC+08:00) with mandatory reason and atomic rollback."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Unit#207!Pass"
        hashed = hash_passcode(self.passcode)
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Hall")
        self.requester = UserAccount.objects.create(
            login_id="REQ-207",
            given_name="Paolo",
            family_name="Reyes",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.staff = UserAccount.objects.create(
            login_id="SUP-207",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS Reschedule Unit",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.staff,
        )
        self.staff.unit = self.unit
        self.staff.save(update_fields=["unit"])

        self.orig_start = datetime(2026, 5, 11, 8, 30, tzinfo=MANILA_TZ)
        self.orig_end = datetime(2026, 5, 11, 15, 0, tzinfo=MANILA_TZ)
        self.sr = ServiceRequest.objects.create(
            request_number="SR-2026-20701",
            source=ServiceRequest.Source.WEB,
            room_number="105",
            details="Exhaust fan bearing replacement in machine shop.",
            status=ServiceRequest.Status.PROCESSED,
            triage_priority=PriorityLevel.ORANGE,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Replace exhaust fan motor bearings.",
            priority_level=PriorityLevel.ORANGE,
            planned_start=self.orig_start,
            planned_end=self.orig_end,
            status=Task.Status.PENDING,
            request=self.sr,
        )
        self.client.post(
            reverse("unit:login"),
            data={"login_id": self.staff.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_get_renders_manila_local_datetime_inputs_and_rejects_empty_reason_or_inverted_dates(self) -> None:
        url = reverse("unit:task_reschedule", kwargs={"task_id": self.task.task_id})
        get_resp = self.client.get(url, secure=True)
        self.assertEqual(get_resp.status_code, 200)
        get_html = get_resp.content.decode("utf-8")
        self.assertIn("2026-05-11T08:30", get_html)
        self.assertIn("2026-05-11T15:00", get_html)

        # Empty reason -> 400 + aria-invalid
        r_empty = self.client.post(
            url,
            data={
                "planned_start": "2026-05-12T09:00",
                "planned_end": "2026-05-12T16:00",
                "reason": "   ",
            },
            secure=True,
        )
        self.assertEqual(r_empty.status_code, 400)
        self.assertIn('aria-invalid="true"', r_empty.content.decode("utf-8"))

        # planned_end < planned_start -> 400 + exact message
        r_inv = self.client.post(
            url,
            data={
                "planned_start": "2026-05-12T16:00",
                "planned_end": "2026-05-12T09:00",
                "reason": "Class schedule shift.",
            },
            secure=True,
        )
        self.assertEqual(r_inv.status_code, 400)
        self.assertIn("Planned end cannot be before planned start.", r_inv.content.decode("utf-8"))
        self.task.refresh_from_db()
        self.assertEqual(self.task.planned_start, self.orig_start)
        self.assertEqual(self.task.planned_end, self.orig_end)

    def test_valid_reschedule_including_weekend_logs_utc8_audit_rolls_back_on_error_and_blocks_in_progress(self) -> None:
        url = reverse("unit:task_reschedule", kwargs={"task_id": self.task.task_id})

        # Audit write failure rolls back schedule change
        with patch("unit.services.AuditLogEntry.objects.create", side_effect=DatabaseError("audit fail")):
            fail = self.client.post(
                url,
                data={
                    "planned_start": "2026-05-16T08:00",
                    "planned_end": "2026-05-16T12:00",
                    "reason": "Roll back check.",
                },
                secure=True,
            )
        self.assertEqual(fail.status_code, 500)
        self.task.refresh_from_db()
        self.assertEqual(self.task.planned_start, self.orig_start)

        # Saturday 2026-05-16 reschedule succeeds with zero weekend overtime escalation (CON-12)
        reason = "Shifted to Saturday morning window requested by Machine Shop coordinator."
        ok = self.client.post(
            url,
            data={
                "planned_start": "2026-05-16T08:00",
                "planned_end": "2026-05-16T12:30",
                "reason": reason,
            },
            secure=True,
        )
        self.assertEqual(ok.status_code, 302)
        self.task.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.PENDING)
        self.assertEqual(self.task.escalation_level, EscalationLevel.NONE)
        self.assertEqual(self.task.planned_start.astimezone(MANILA_TZ).strftime("%Y-%m-%d %H:%M"), "2026-05-16 08:00")
        audit = AuditLogEntry.objects.get(
            user=self.staff,
            request=self.sr,
            action=AuditLogEntry.Action.DATE_CHANGE,
        )
        self.assertIn("2026-05-11 08:30 (UTC+08:00)", audit.old_value)
        self.assertIn("2026-05-16 08:00 (UTC+08:00)", audit.new_value)
        self.assertEqual(audit.reason, reason)

        # In Progress task cannot be rescheduled via Pending/Awaiting Approval endpoint -> 409
        self.task.status = Task.Status.IN_PROGRESS
        self.task.save(update_fields=["status"])
        conflict = self.client.post(
            url,
            data={
                "planned_start": "2026-05-17T08:00",
                "planned_end": "2026-05-17T12:00",
                "reason": "Too late to reschedule.",
            },
            secure=True,
        )
        self.assertEqual(conflict.status_code, 409)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitTaskPriorityOverrideTC209Tests(TestCase):
    """TC-209 / FR-074: Manual layered SLA priority override across Unit Staff, Director, and VPA with atomic audit rollback."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Unit#209!Pass"
        hashed = hash_passcode(self.passcode)
        self.office = Office.objects.create(name="University Computer Center")
        self.building = Building.objects.create(name="Excel Center")
        self.requester = UserAccount.objects.create(
            login_id="REQ-209",
            given_name="Dino",
            family_name="Cruz",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.staff = UserAccount.objects.create(
            login_id="SUP-209",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.director = UserAccount.objects.create(
            login_id="DIR-209",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.vpa = UserAccount.objects.create(
            login_id="VPA-209",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hashed,
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS Priority Override Unit",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.staff,
        )
        self.staff.unit = self.unit
        self.staff.save(update_fields=["unit"])

        self.sr = ServiceRequest.objects.create(
            request_number="SR-2026-20901",
            source=ServiceRequest.Source.WEB,
            room_number="210",
            details="Server room UPS bypass switch inspection.",
            status=ServiceRequest.Status.PROCESSED,
            triage_priority=PriorityLevel.YELLOW,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Inspect UPS bypass transfer switch.",
            priority_level=PriorityLevel.YELLOW,
            planned_start=datetime(2026, 5, 11, 9, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 11, 12, 0, tzinfo=MANILA_TZ),
            status=Task.Status.PENDING,
            request=self.sr,
        )
        self.client.post(
            reverse("unit:login"),
            data={"login_id": self.staff.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_layered_sla_override_audit_rollback_closed_task_409_and_shared_director_vpa_capability(self) -> None:
        from core.approvals import override_open_task_priority

        url = reverse("unit:task_priority_override", kwargs={"task_id": self.task.task_id})
        get_html = self.client.get(url, secure=True).content.decode("utf-8")
        self.assertIn("Red · 1–2 days", get_html)
        self.assertIn("Blue · Project", get_html)
        self.assertNotIn("4 · Critical", get_html)

        # Legacy integer priority rejected with 400
        bad = self.client.post(url, data={"priority_level": "4", "reason": "Legacy integer"}, secure=True)
        self.assertEqual(bad.status_code, 400)

        # Simulated AuditLogEntry DB failure rolls back completely (FR-075)
        with patch("core.approvals.AuditLogEntry.objects.create", side_effect=DatabaseError("audit down")):
            fail = self.client.post(
                url,
                data={"priority_level": PriorityLevel.RED, "reason": "Must roll back"},
                secure=True,
            )
        self.assertEqual(fail.status_code, 500)
        self.task.refresh_from_db()
        self.assertEqual(self.task.priority_level, PriorityLevel.YELLOW)
        self.assertEqual(self.task.priority_rank, 2)

        # Valid Unit Staff override to Red
        ok = self.client.post(
            url,
            data={"priority_level": PriorityLevel.RED, "reason": "UPS alarm triggered during peak load."},
            secure=True,
        )
        self.assertEqual(ok.status_code, 302)
        self.task.refresh_from_db()
        self.assertEqual(self.task.priority_level, PriorityLevel.RED)
        self.assertEqual(self.task.priority_rank, 4)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.staff,
                request=self.sr,
                action=AuditLogEntry.Action.PRIORITY_OVERRIDE,
                old_value=PriorityLevel.YELLOW,
                new_value=PriorityLevel.RED,
            ).exists()
        )

        # Shared Director and VPA override capabilities also work on open tasks
        override_open_task_priority(
            actor=self.director,
            task_id=self.task.task_id,
            priority_level=PriorityLevel.ORANGE,
            reason="Director stabilized SLA window.",
        )
        self.task.refresh_from_db()
        self.assertEqual(self.task.priority_level, PriorityLevel.ORANGE)

        override_open_task_priority(
            actor=self.vpa,
            task_id=self.task.task_id,
            priority_level=PriorityLevel.BLUE,
            reason="Bundled into campus UPS upgrade project.",
        )
        self.task.refresh_from_db()
        self.assertEqual(self.task.priority_level, PriorityLevel.BLUE)
        self.assertEqual(self.task.priority_rank, 1)

        # Closed tasks (Finished, Confirmed, Discarded) reject overrides with 409
        for closed_status in (Task.Status.FINISHED, Task.Status.CONFIRMED, Task.Status.DISCARDED):
            with self.subTest(closed_status=closed_status):
                self.task.status = closed_status
                self.task.save(update_fields=["status"])
                closed_resp = self.client.post(
                    url,
                    data={"priority_level": PriorityLevel.RED, "reason": "Try closed override"},
                    secure=True,
                )
                self.assertEqual(closed_resp.status_code, 409)
                self.task.refresh_from_db()
                self.assertEqual(self.task.priority_level, PriorityLevel.BLUE)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class PendingTaskEditFR086TC221Tests(TestCase):
    """TC-221 / FR-086: Edit Pending task details in place under strict 1:1 request-to-task uniqueness."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Unit#221!Pass"
        hashed = hash_passcode(self.passcode)
        self.office = Office.objects.create(name="College of Hospitality Management")
        self.building = Building.objects.create(name="CHM Building")
        self.requester = UserAccount.objects.create(
            login_id="REQ-221",
            given_name="Grace",
            family_name="Navarro",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.staff_a = UserAccount.objects.create(
            login_id="SEC-221A",
            given_name="Lorna",
            family_name="Cruz",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_a = Unit.objects.create(
            name="FMS Unit A 221",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="Unit A guidance.",
            supervisor=self.staff_a,
        )
        self.staff_a.unit = self.unit_a
        self.staff_a.save(update_fields=["unit"])

        self.staff_b = UserAccount.objects.create(
            login_id="SEC-221B",
            given_name="Nilo",
            family_name="Gomez",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_b = Unit.objects.create(
            name="FMS Unit B 221",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="Unit B guidance.",
            supervisor=self.staff_b,
        )
        self.staff_b.unit = self.unit_b
        self.staff_b.save(update_fields=["unit"])

        self.sr_fresh = ServiceRequest.objects.create(
            request_number="SR-2026-22101",
            source=ServiceRequest.Source.WEB,
            room_number="102",
            details="Kitchen grease trap seal leaking during culinary lab.",
            status=ServiceRequest.Status.PROCESSED,
            triage_priority=PriorityLevel.YELLOW,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit_a,
        )
        self.task_fresh = Task.objects.create(
            description="Reseal grease trap lid gasket.",
            priority_level=PriorityLevel.YELLOW,
            planned_start=datetime(2026, 5, 12, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 12, 11, 0, tzinfo=MANILA_TZ),
            status=Task.Status.PENDING,
            request=self.sr_fresh,
        )

        # Rework-returned Pending task (FR-021 -> FR-086)
        self.sr_rework = ServiceRequest.objects.create(
            request_number="SR-2026-22102",
            source=ServiceRequest.Source.WEB,
            room_number="104",
            details="Range hood exhaust damper rattling loudly.",
            status=ServiceRequest.Status.PROCESSED,
            triage_priority=PriorityLevel.ORANGE,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit_a,
        )
        self.task_rework = Task.objects.create(
            description="Tighten range hood damper linkage.",
            priority_level=PriorityLevel.ORANGE,
            planned_start=datetime(2026, 5, 10, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 10, 11, 0, tzinfo=MANILA_TZ),
            status=Task.Status.PENDING,
            denial_reason="Damper still vibrates at high fan speed; replace worn bushing.",
            request=self.sr_rework,
        )

        self.sr_other = ServiceRequest.objects.create(
            request_number="SR-2026-22199",
            source=ServiceRequest.Source.WEB,
            room_number="205",
            details="Other unit request.",
            status=ServiceRequest.Status.PROCESSED,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit_b,
        )
        self.task_other = Task.objects.create(
            description="Other unit pending task.",
            priority_level=PriorityLevel.BLUE,
            planned_start=datetime(2026, 5, 12, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 12, 12, 0, tzinfo=MANILA_TZ),
            status=Task.Status.PENDING,
            request=self.sr_other,
        )
        self.client.post(
            reverse("unit:login"),
            data={"login_id": self.staff_a.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_edit_fresh_and_rework_pending_tasks_in_place_preserving_1_to_1_and_logging_utc8_audit(self) -> None:
        orig_id = self.task_fresh.task_id
        url_fresh = reverse("unit:task_edit", kwargs={"task_id": orig_id})
        get_resp = self.client.get(url_fresh, secure=True)
        self.assertEqual(get_resp.status_code, 200)
        self.assertIn("Edit task", self.client.get(reverse("unit:dashboard"), secure=True).content.decode("utf-8"))

        # Edit fresh Pending task
        resp1 = self.client.post(
            url_fresh,
            data={
                "description": "Replace grease trap silicone gasket and stainless clamps.",
                "priority_level": PriorityLevel.RED,
                "planned_start": "2026-05-13T07:30",
                "planned_end": "2026-05-13T10:30",
            },
            secure=True,
        )
        self.assertEqual(resp1.status_code, 302)
        self.assertEqual(Task.objects.filter(request=self.sr_fresh).count(), 1)
        self.task_fresh.refresh_from_db()
        self.assertEqual(self.task_fresh.task_id, orig_id)
        self.assertEqual(self.task_fresh.description, "Replace grease trap silicone gasket and stainless clamps.")
        self.assertEqual(self.task_fresh.priority_level, PriorityLevel.RED)
        self.assertEqual(self.task_fresh.priority_rank, 4)
        self.assertEqual(self.task_fresh.planned_start.astimezone(MANILA_TZ).strftime("%Y-%m-%d %H:%M"), "2026-05-13 07:30")
        audit1 = AuditLogEntry.objects.get(
            user=self.staff_a,
            request=self.sr_fresh,
            action=AuditLogEntry.Action.TASK_EDIT,
        )
        self.assertIn("2026-05-12 08:00 (UTC+08:00)", audit1.old_value)
        self.assertIn("2026-05-13 07:30 (UTC+08:00)", audit1.new_value)

        # Edit rework-returned Pending task (displays denial_reason on GET, preserves 1:1 on POST)
        rework_id = self.task_rework.task_id
        url_rework = reverse("unit:task_edit", kwargs={"task_id": rework_id})
        rework_html = self.client.get(url_rework, secure=True).content.decode("utf-8")
        self.assertIn("Damper still vibrates at high fan speed; replace worn bushing.", rework_html)
        resp2 = self.client.post(
            url_rework,
            data={
                "description": "Replace range hood damper bronze bushing and rebalance fan.",
                "priority_level": PriorityLevel.RED,
                "planned_start": "2026-05-14T08:00",
                "planned_end": "2026-05-14T12:00",
            },
            secure=True,
        )
        self.assertEqual(resp2.status_code, 302)
        self.assertEqual(Task.objects.filter(request=self.sr_rework).count(), 1)
        self.task_rework.refresh_from_db()
        self.assertEqual(self.task_rework.task_id, rework_id)
        self.assertEqual(self.task_rework.description, "Replace range hood damper bronze bushing and rebalance fan.")

    def test_validation_400_non_pending_409_cross_unit_403_and_audit_rollback_500(self) -> None:
        url = reverse("unit:task_edit", kwargs={"task_id": self.task_fresh.task_id})

        # Empty description -> 400 + aria-invalid
        r_empty = self.client.post(
            url,
            data={
                "description": "   ",
                "priority_level": PriorityLevel.YELLOW,
                "planned_start": "2026-05-13T08:00",
                "planned_end": "2026-05-13T10:00",
            },
            secure=True,
        )
        self.assertEqual(r_empty.status_code, 400)
        self.assertIn('aria-invalid="true"', r_empty.content.decode("utf-8"))

        # planned_end < planned_start -> 400 + exact message
        r_inv = self.client.post(
            url,
            data={
                "description": "Valid description",
                "priority_level": PriorityLevel.YELLOW,
                "planned_start": "2026-05-13T14:00",
                "planned_end": "2026-05-13T09:00",
            },
            secure=True,
        )
        self.assertEqual(r_inv.status_code, 400)
        self.assertIn("Planned end cannot be before planned start.", r_inv.content.decode("utf-8"))
        self.task_fresh.refresh_from_db()
        self.assertEqual(self.task_fresh.description, "Reseal grease trap lid gasket.")

        # Audit write failure rolls back task edits completely (FR-075)
        with patch("unit.services.AuditLogEntry.objects.create", side_effect=DatabaseError("audit down")):
            fail = self.client.post(
                url,
                data={
                    "description": "Must roll back on audit failure.",
                    "priority_level": PriorityLevel.RED,
                    "planned_start": "2026-05-15T08:00",
                    "planned_end": "2026-05-15T11:00",
                },
                secure=True,
            )
        self.assertEqual(fail.status_code, 500)
        self.task_fresh.refresh_from_db()
        self.assertEqual(self.task_fresh.description, "Reseal grease trap lid gasket.")
        self.assertEqual(self.task_fresh.priority_level, PriorityLevel.YELLOW)

        # Every non-Pending status rejected with HTTP 409
        for non_pending in (
            Task.Status.AWAITING_APPROVAL,
            Task.Status.IN_PROGRESS,
            Task.Status.FINISHED,
            Task.Status.CONFIRMED,
            Task.Status.DISCARDED,
        ):
            with self.subTest(status=non_pending):
                self.task_fresh.status = non_pending
                self.task_fresh.save(update_fields=["status"])
                conflict = self.client.post(
                    url,
                    data={
                        "description": "Attempt edit while not Pending.",
                        "priority_level": PriorityLevel.RED,
                        "planned_start": "2026-05-15T08:00",
                        "planned_end": "2026-05-15T11:00",
                    },
                    secure=True,
                )
                self.assertEqual(conflict.status_code, 409)
                self.task_fresh.refresh_from_db()
                self.assertEqual(self.task_fresh.description, "Reseal grease trap lid gasket.")

        # Cross-unit IDOR attempt returns 403 and logs Denied access (NFR-018)
        other_url = reverse("unit:task_edit", kwargs={"task_id": self.task_other.task_id})
        forbidden = self.client.get(other_url, secure=True)
        self.assertEqual(forbidden.status_code, 403)
        self.assertEqual(forbidden.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.staff_a,
                action=AuditLogEntry.Action.DENIED_ACCESS,
            ).exists()
        )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitCrewAssignmentTC030Tests(TestCase):
    """TC-030 / FR-030: Assign Available crew member to open task, transition to Occupied, block closed tasks & cross-unit."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Unit#030!Pass"
        hashed = hash_passcode(self.passcode)
        self.office = Office.objects.create(name="College of Agriculture")
        self.building = Building.objects.create(name="Lenwood Edge Hall")
        self.requester = UserAccount.objects.create(
            login_id="REQ-030",
            given_name="Luis",
            family_name="Mendoza",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.staff_a = UserAccount.objects.create(
            login_id="SUP-030A",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_a = Unit.objects.create(
            name="FMS Assign Unit A",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="Unit A guidance.",
            supervisor=self.staff_a,
        )
        self.staff_a.unit = self.unit_a
        self.staff_a.save(update_fields=["unit"])

        self.staff_b = UserAccount.objects.create(
            login_id="SUP-030B",
            given_name="Nilo",
            family_name="Gomez",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_b = Unit.objects.create(
            name="FMS Assign Unit B",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="Unit B guidance.",
            supervisor=self.staff_b,
        )
        self.staff_b.unit = self.unit_b
        self.staff_b.save(update_fields=["unit"])

        self.crew_avail = CrewMember.objects.create(
            given_name="Arturo",
            family_name="Mendoza",
            maintenance_level=3,
            status=CrewMember.Status.AVAILABLE,
            unit=self.unit_a,
        )
        self.crew_other = CrewMember.objects.create(
            given_name="Bruno",
            family_name="Dizon",
            maintenance_level=3,
            status=CrewMember.Status.AVAILABLE,
            unit=self.unit_b,
        )

        self.sr_open = ServiceRequest.objects.create(
            request_number="SR-2026-03001",
            source=ServiceRequest.Source.WEB,
            room_number="101",
            details="Repair greenhouse irrigation booster switch.",
            status=ServiceRequest.Status.PROCESSED,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit_a,
        )
        self.task_open = Task.objects.create(
            description="Replace pressure switch on irrigation booster.",
            priority_level=PriorityLevel.RED,
            planned_start=datetime(2026, 5, 12, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 12, 12, 0, tzinfo=MANILA_TZ),
            status=Task.Status.PENDING,
            request=self.sr_open,
        )

        self.sr_finished = ServiceRequest.objects.create(
            request_number="SR-2026-03002",
            source=ServiceRequest.Source.WEB,
            room_number="102",
            details="Finished task request.",
            status=ServiceRequest.Status.PROCESSED,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit_a,
        )
        self.task_finished = Task.objects.create(
            description="Already finished task.",
            priority_level=PriorityLevel.YELLOW,
            planned_start=datetime(2026, 5, 10, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 10, 12, 0, tzinfo=MANILA_TZ),
            status=Task.Status.FINISHED,
            request=self.sr_finished,
        )
        self.client.post(
            reverse("unit:login"),
            data={"login_id": self.staff_a.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_assign_available_crew_htmx_closed_task_409_cross_unit_and_audit_rollback(self) -> None:
        open_url = reverse("unit:task_assign_crew", kwargs={"task_id": self.task_open.task_id})
        fin_url = reverse("unit:task_assign_crew", kwargs={"task_id": self.task_finished.task_id})

        # Finished task rejects assignment with 409 and keeps crew Available
        closed_resp = self.client.post(
            fin_url,
            data={"crew_id": self.crew_avail.crew_id},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(closed_resp.status_code, 409)
        self.crew_avail.refresh_from_db()
        self.assertEqual(self.crew_avail.status, CrewMember.Status.AVAILABLE)
        self.assertEqual(TaskAssignment.objects.count(), 0)

        # Cross-unit crew_id rejected with 404
        cross_resp = self.client.post(
            open_url,
            data={"crew_id": self.crew_other.crew_id},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(cross_resp.status_code, 404)
        self.assertEqual(TaskAssignment.objects.count(), 0)

        # Audit failure rolls back assignment completely (FR-075)
        with patch("unit.services.AuditLogEntry.objects.create", side_effect=DatabaseError("audit down")):
            fail = self.client.post(
                open_url,
                data={"crew_id": self.crew_avail.crew_id},
                headers={"HX-Request": "true"},
                secure=True,
            )
        self.assertEqual(fail.status_code, 500)
        self.crew_avail.refresh_from_db()
        self.assertEqual(self.crew_avail.status, CrewMember.Status.AVAILABLE)
        self.assertEqual(TaskAssignment.objects.count(), 0)

        # Valid HTMX assignment creates TaskAssignment (UTC+08:00), sets Occupied, and logs Crew assignment
        ok = self.client.post(
            open_url,
            data={"crew_id": self.crew_avail.crew_id},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(ok.status_code, 200)
        html = ok.content.decode("utf-8")
        self.assertIn("Arturo Mendoza", html)
        self.assertIn('hx-swap-oob="beforeend"', html)
        self.crew_avail.refresh_from_db()
        self.assertEqual(self.crew_avail.status, CrewMember.Status.OCCUPIED)
        assignment = TaskAssignment.objects.get(task=self.task_open, crew=self.crew_avail)
        self.assertIsNotNone(assignment.assigned_at)
        self.assertIsNone(assignment.released_at)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.staff_a,
                request=self.sr_open,
                action=AuditLogEntry.Action.CREW_ASSIGNMENT,
            ).exists()
        )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class CrewDiscretionaryPullOutFR084TC219Tests(TestCase):
    """TC-219 / FR-084: Reassign Occupied crew across higher, equal, or lower priority tasks with mandatory release reason."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Unit#219!Pass"
        hashed = hash_passcode(self.passcode)
        self.office = Office.objects.create(name="College of Theology")
        self.building = Building.objects.create(name="Theology Hall")
        self.requester = UserAccount.objects.create(
            login_id="REQ-219",
            given_name="Ruth",
            family_name="Castillo",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.staff = UserAccount.objects.create(
            login_id="SUP-219",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS PullOut Unit",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.staff,
        )
        self.staff.unit = self.unit
        self.staff.save(update_fields=["unit"])

        self.crew = CrewMember.objects.create(
            given_name="Eduardo",
            family_name="Soriano",
            maintenance_level=4,
            status=CrewMember.Status.OCCUPIED,
            unit=self.unit,
        )
        self.task_blue = self._make_task("SR-2026-21901", "Multi-week Blue repainting project", PriorityLevel.BLUE)
        self.task_red = self._make_task("SR-2026-21902", "Urgent Red pipe burst", PriorityLevel.RED)
        self.task_red_equal = self._make_task("SR-2026-21903", "Second Red electrical hazard", PriorityLevel.RED)
        self.task_yellow_low = self._make_task("SR-2026-21904", "Quick 20-minute Yellow door latch fix", PriorityLevel.YELLOW)
        self.initial_assignment = TaskAssignment.objects.create(task=self.task_blue, crew=self.crew)

        self.client.post(
            reverse("unit:login"),
            data={"login_id": self.staff.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def _make_task(self, req_num: str, desc: str, prio: str) -> Task:
        sr = ServiceRequest.objects.create(
            request_number=req_num,
            source=ServiceRequest.Source.WEB,
            room_number="101",
            details=f"Details for {desc}.",
            status=ServiceRequest.Status.PROCESSED,
            triage_priority=prio,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit,
        )
        return Task.objects.create(
            description=desc,
            priority_level=prio,
            planned_start=datetime(2026, 5, 12, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 15, 17, 0, tzinfo=MANILA_TZ),
            status=Task.Status.IN_PROGRESS,
            request=sr,
        )

    def test_pull_out_higher_equal_and_lower_priority_with_mandatory_reason_and_db_rollback(self) -> None:
        url_red = reverse("unit:task_assign_crew", kwargs={"task_id": self.task_red.task_id})
        url_red_eq = reverse("unit:task_assign_crew", kwargs={"task_id": self.task_red_equal.task_id})
        url_yellow = reverse("unit:task_assign_crew", kwargs={"task_id": self.task_yellow_low.task_id})

        # 1) Empty or whitespace-only release_reason rejected with HTTP 400; crew stays on task_blue
        for bad_reason in ("", "   ", "r" * 301):
            with self.subTest(reason_len=len(bad_reason)):
                bad = self.client.post(
                    url_red,
                    data={"crew_id": self.crew.crew_id, "release_reason": bad_reason},
                    headers={"HX-Request": "true"},
                    secure=True,
                )
                self.assertEqual(bad.status_code, 400)
                self.initial_assignment.refresh_from_db()
                self.assertIsNone(self.initial_assignment.released_at)
                self.assertFalse(TaskAssignment.objects.filter(task=self.task_red).exists())

        # 2) DB failure during reassignment rolls back completely leaving crew on task_blue
        with patch("unit.services.AuditLogEntry.objects.create", side_effect=DatabaseError("audit down")):
            fail = self.client.post(
                url_red,
                data={"crew_id": self.crew.crew_id, "release_reason": "Emergency pipe burst pull-out."},
                headers={"HX-Request": "true"},
                secure=True,
            )
        self.assertEqual(fail.status_code, 500)
        self.initial_assignment.refresh_from_db()
        self.assertIsNone(self.initial_assignment.released_at)
        self.assertFalse(TaskAssignment.objects.filter(task=self.task_red).exists())

        # 3) Higher-priority pull-out: Blue -> Red
        r1 = self.client.post(
            url_red,
            data={"crew_id": self.crew.crew_id, "release_reason": "Pulled from Blue project for urgent Red pipe burst."},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(r1.status_code, 200)
        self.initial_assignment.refresh_from_db()
        self.assertIsNotNone(self.initial_assignment.released_at)
        self.assertEqual(
            self.initial_assignment.release_reason,
            "Pulled from Blue project for urgent Red pipe burst.",
        )
        a_red = TaskAssignment.objects.get(task=self.task_red, crew=self.crew, released_at__isnull=True)

        # 4) Equal-priority discretionary pull-out: Red -> Red (BR-35)
        r2 = self.client.post(
            url_red_eq,
            data={"crew_id": self.crew.crew_id, "release_reason": "Shifted between Red tasks after isolating water valve."},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(r2.status_code, 200)
        a_red.refresh_from_db()
        self.assertIsNotNone(a_red.released_at)
        a_red_eq = TaskAssignment.objects.get(task=self.task_red_equal, crew=self.crew, released_at__isnull=True)

        # 5) Lower-priority discretionary pull-out: Red -> Yellow (BR-35)
        r3 = self.client.post(
            url_yellow,
            data={"crew_id": self.crew.crew_id, "release_reason": "Discretionary 15-minute latch repair in adjacent room."},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(r3.status_code, 200)
        a_red_eq.refresh_from_db()
        self.assertIsNotNone(a_red_eq.released_at)
        a_yellow = TaskAssignment.objects.get(task=self.task_yellow_low, crew=self.crew, released_at__isnull=True)
        self.assertIsNone(a_yellow.released_at)
        self.crew.refresh_from_db()
        self.assertEqual(self.crew.status, CrewMember.Status.OCCUPIED)
        self.assertEqual(
            AuditLogEntry.objects.filter(
                user=self.staff,
                action=AuditLogEntry.Action.CREW_PULL_OUT,
            ).count(),
            3,
        )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class CrewDuplicateAssignmentFR085TC220Tests(TestCase):
    """TC-220 / FR-085: Reject duplicate active assignment to the SAME task with HTTP 409 'Already assigned to this task.'."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Unit#220!Pass"
        hashed = hash_passcode(self.passcode)
        self.office = Office.objects.create(name="College of Pharmacy")
        self.building = Building.objects.create(name="Johnson Hall")
        self.requester = UserAccount.objects.create(
            login_id="REQ-220",
            given_name="Irene",
            family_name="Flores",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.staff = UserAccount.objects.create(
            login_id="SUP-220",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS Duplicate Guard Unit",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.staff,
        )
        self.staff.unit = self.unit
        self.staff.save(update_fields=["unit"])

        self.crew = CrewMember.objects.create(
            given_name="Rolando",
            family_name="Pascual",
            maintenance_level=3,
            status=CrewMember.Status.OCCUPIED,
            unit=self.unit,
        )
        sr_x = ServiceRequest.objects.create(
            request_number="SR-2026-22001",
            source=ServiceRequest.Source.WEB,
            room_number="201",
            details="Repair fume hood sash counterweight.",
            status=ServiceRequest.Status.PROCESSED,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit,
        )
        self.task_x = Task.objects.create(
            description="Re-cable fume hood sash counterweight.",
            priority_level=PriorityLevel.RED,
            planned_start=datetime(2026, 5, 12, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 12, 12, 0, tzinfo=MANILA_TZ),
            status=Task.Status.PENDING,
            request=sr_x,
        )
        sr_y = ServiceRequest.objects.create(
            request_number="SR-2026-22002",
            source=ServiceRequest.Source.WEB,
            room_number="202",
            details="Adjust lab stool pneumatic cylinder.",
            status=ServiceRequest.Status.PROCESSED,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit,
        )
        self.task_y = Task.objects.create(
            description="Replace lab stool cylinder.",
            priority_level=PriorityLevel.BLUE,
            planned_start=datetime(2026, 5, 12, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 12, 12, 0, tzinfo=MANILA_TZ),
            status=Task.Status.PENDING,
            request=sr_y,
        )
        TaskAssignment.objects.create(task=self.task_x, crew=self.crew)
        self.client.post(
            reverse("unit:login"),
            data={"login_id": self.staff.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_duplicate_same_task_rejected_409_while_different_lower_priority_task_succeeds(self) -> None:
        url_x = reverse("unit:task_assign_crew", kwargs={"task_id": self.task_x.task_id})
        url_y = reverse("unit:task_assign_crew", kwargs={"task_id": self.task_y.task_id})

        dup = self.client.post(
            url_x,
            data={"crew_id": self.crew.crew_id, "release_reason": "Accidental re-submit on same task."},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(dup.status_code, 409)
        self.assertIn("Already assigned to this task.", dup.content.decode("utf-8"))
        self.assertEqual(
            TaskAssignment.objects.filter(task=self.task_x, crew=self.crew, released_at__isnull=True).count(),
            1,
        )

        # Moving to different lower-priority Task Y (Red -> Blue) succeeds per FR-084 / BR-35
        ok = self.client.post(
            url_y,
            data={"crew_id": self.crew.crew_id, "release_reason": "Waiting on fume hood spare cable delivery."},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(
            TaskAssignment.objects.filter(task=self.task_y, crew=self.crew, released_at__isnull=True).count(),
            1,
        )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitTaskStartTC205Tests(TestCase):
    """TC-205 / FR-070: Start Pending task with actualStart (UTC+08:00), HTMX swap, and block unapproved/discarded tasks with 409."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Unit#205!Pass"
        hashed = hash_passcode(self.passcode)
        self.office = Office.objects.create(name="College of Medicine")
        self.building = Building.objects.create(name="Medicine Building")
        self.requester = UserAccount.objects.create(
            login_id="REQ-205",
            given_name="Clara",
            family_name="Reyes",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.staff = UserAccount.objects.create(
            login_id="SUP-205",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS Start Unit 205",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.staff,
        )
        self.staff.unit = self.unit
        self.staff.save(update_fields=["unit"])

        self.task_pending = self._make_task("SR-2026-20501", "Pending Saturday luminaire repair", Task.Status.PENDING)
        self.task_awaiting = self._make_task("SR-2026-20502", "Awaiting Director approval task", Task.Status.AWAITING_APPROVAL)
        self.task_discarded = self._make_task("SR-2026-20503", "Discarded declined task", Task.Status.DISCARDED)

        self.client.post(
            reverse("unit:login"),
            data={"login_id": self.staff.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def _make_task(self, num: str, desc: str, status: str) -> Task:
        sr = ServiceRequest.objects.create(
            request_number=num,
            source=ServiceRequest.Source.WEB,
            room_number="101",
            details=f"Details for {desc}.",
            status=ServiceRequest.Status.PROCESSED,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit,
        )
        return Task.objects.create(
            description=desc,
            priority_level=PriorityLevel.RED,
            planned_start=datetime(2026, 5, 16, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 16, 12, 0, tzinfo=MANILA_TZ),
            status=status,
            request=sr,
        )

    def test_awaiting_approval_and_discarded_refused_with_409_exact_message_and_pending_starts_cleanly(self) -> None:
        for unapproved in (self.task_awaiting, self.task_discarded):
            with self.subTest(status=unapproved.status):
                url = reverse("unit:task_start", kwargs={"task_id": unapproved.task_id})
                resp = self.client.post(url, headers={"HX-Request": "true"}, secure=True)
                self.assertEqual(resp.status_code, 409)
                self.assertIn("Task is not approved to start.", resp.content.decode("utf-8"))
                unapproved.refresh_from_db()
                self.assertIsNone(unapproved.actual_start)

        # Audit failure rolls back start
        start_url = reverse("unit:task_start", kwargs={"task_id": self.task_pending.task_id})
        with patch("unit.services.AuditLogEntry.objects.create", side_effect=DatabaseError("audit down")):
            fail = self.client.post(start_url, headers={"HX-Request": "true"}, secure=True)
        self.assertEqual(fail.status_code, 500)
        self.task_pending.refresh_from_db()
        self.assertEqual(self.task_pending.status, Task.Status.PENDING)
        self.assertIsNone(self.task_pending.actual_start)

        # Valid HTMX start with explicit Saturday UTC+08:00 actual_start (no weekend overtime gate per CON-12)
        ok = self.client.post(
            start_url,
            data={"actual_start": "2026-05-16T08:15"},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(ok.status_code, 200)
        html = ok.content.decode("utf-8")
        self.assertIn('id="prioritized-tasks"', html)
        self.assertIn('hx-swap-oob="beforeend"', html)
        self.task_pending.refresh_from_db()
        self.assertEqual(self.task_pending.status, Task.Status.IN_PROGRESS)
        self.assertIsNotNone(self.task_pending.actual_start)
        assert self.task_pending.actual_start is not None
        self.assertEqual(
            self.task_pending.actual_start.astimezone(MANILA_TZ).strftime("%Y-%m-%d %H:%M"),
            "2026-05-16 08:15",
        )
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.staff,
                request=self.task_pending.request,
                action=AuditLogEntry.Action.STATUS_CHANGE,
            ).exists()
        )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitTaskFinishDateTimeTC206Tests(TestCase):
    """TC-206 / FR-071: Mark task Finished with actualFinish DateTime (UTC+08:00), validate >= actualStart, compute metrics, notify requester."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Unit#206!Pass"
        hashed = hash_passcode(self.passcode)
        self.office = Office.objects.create(name="College of Dentistry")
        self.building = Building.objects.create(name="Dentistry Hall")
        self.requester = UserAccount.objects.create(
            login_id="REQ-206",
            given_name="Miguel",
            family_name="Torres",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.staff = UserAccount.objects.create(
            login_id="SUP-206",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS Finish Unit 206",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.staff,
        )
        self.staff.unit = self.unit
        self.staff.save(update_fields=["unit"])

        self.sr = ServiceRequest.objects.create(
            request_number="SR-2026-20601",
            source=ServiceRequest.Source.WEB,
            room_number="303",
            details="Dental chair compressor line pressure drop.",
            status=ServiceRequest.Status.PROCESSED,
            triage_priority=PriorityLevel.RED,
            target_completion_at=datetime(2026, 5, 11, 17, 0, tzinfo=MANILA_TZ),
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Replace dental compressor air regulator.",
            priority_level=PriorityLevel.RED,
            planned_start=datetime(2026, 5, 11, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 11, 17, 0, tzinfo=MANILA_TZ),
            actual_start=datetime(2026, 5, 11, 10, 0, tzinfo=MANILA_TZ),
            status=Task.Status.IN_PROGRESS,
            request=self.sr,
        )
        self.client.post(
            reverse("unit:login"),
            data={"login_id": self.staff.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_finish_before_start_or_future_rejected_400_and_valid_finish_saves_metrics_and_notifies_requester(self) -> None:
        url = reverse("unit:task_finish", kwargs={"task_id": self.task.task_id})

        # actual_finish < actual_start rejected with HTTP 400 and exact message
        early = self.client.post(
            url,
            data={"actual_finish": "2026-05-11T09:30"},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(early.status_code, 400)
        self.assertIn(
            "Finish date and time cannot be before the start date and time.",
            early.content.decode("utf-8"),
        )
        self.task.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.IN_PROGRESS)
        self.assertIsNone(self.task.actual_finish)

        # Future actual_finish (> now) rejected with HTTP 400
        future = self.client.post(
            url,
            data={"actual_finish": "2099-01-01T12:00"},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(future.status_code, 400)
        self.task.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.IN_PROGRESS)

        # Valid actual_finish (2026-05-12 22:00 -> 36h = 1.50 days duration, 29h past target = 2 days delay)
        ok = self.client.post(
            url,
            data={"actual_finish": "2026-05-12T22:00"},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(ok.status_code, 200)
        self.task.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.FINISHED)
        assert self.task.actual_finish is not None
        self.assertEqual(
            self.task.actual_finish.astimezone(MANILA_TZ).strftime("%Y-%m-%d %H:%M"),
            "2026-05-12 22:00",
        )
        self.assertEqual(str(self.task.actual_duration_days), "1.50")
        self.assertEqual(self.task.delay_days, 2)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.staff,
                request=self.sr,
                action=AuditLogEntry.Action.STATUS_CHANGE,
            ).exists()
        )
        self.assertTrue(
            Notification.objects.filter(user=self.requester, request=self.sr).exists()
        )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitTaskFinishCrewReleaseTC204Tests(TestCase):
    """TC-204 / FR-069: Auto-release crew to Available on task finish while preserving On Leave & other open assignments."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Unit#204!Pass"
        hashed = hash_passcode(self.passcode)
        self.office = Office.objects.create(name="University Gymnasium")
        self.building = Building.objects.create(name="CPU Gymnasium")
        self.requester = UserAccount.objects.create(
            login_id="REQ-204",
            given_name="Noel",
            family_name="Tan",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.staff = UserAccount.objects.create(
            login_id="SUP-204",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS Release Unit 204",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.staff,
        )
        self.staff.unit = self.unit
        self.staff.save(update_fields=["unit"])

        self.crew_single = CrewMember.objects.create(
            given_name="Fidel",
            family_name="Ramos",
            maintenance_level=3,
            status=CrewMember.Status.OCCUPIED,
            unit=self.unit,
        )
        self.crew_multi = CrewMember.objects.create(
            given_name="Gregorio",
            family_name="Honasan",
            maintenance_level=4,
            status=CrewMember.Status.OCCUPIED,
            unit=self.unit,
        )
        self.crew_on_leave = CrewMember.objects.create(
            given_name="Hector",
            family_name="Valdez",
            maintenance_level=2,
            status=CrewMember.Status.ON_LEAVE,
            unit=self.unit,
        )

        sr_main = ServiceRequest.objects.create(
            request_number="SR-2026-20401",
            source=ServiceRequest.Source.WEB,
            room_number="BLEACHER",
            details="Repair retractable bleacher motor drive.",
            status=ServiceRequest.Status.PROCESSED,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit,
        )
        self.task_main = Task.objects.create(
            description="Service retractable bleacher gearbox.",
            priority_level=PriorityLevel.RED,
            planned_start=datetime(2026, 5, 11, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 11, 16, 0, tzinfo=MANILA_TZ),
            actual_start=datetime(2026, 5, 11, 8, 30, tzinfo=MANILA_TZ),
            status=Task.Status.IN_PROGRESS,
            request=sr_main,
        )

        sr_other = ServiceRequest.objects.create(
            request_number="SR-2026-20402",
            source=ServiceRequest.Source.WEB,
            room_number="LOCKER",
            details="Ongoing locker room shower piping.",
            status=ServiceRequest.Status.PROCESSED,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit,
        )
        self.task_other_open = Task.objects.create(
            description="Repair locker room shower mixer.",
            priority_level=PriorityLevel.ORANGE,
            planned_start=datetime(2026, 5, 11, 9, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 12, 16, 0, tzinfo=MANILA_TZ),
            status=Task.Status.IN_PROGRESS,
            request=sr_other,
        )

        self.a_single = TaskAssignment.objects.create(task=self.task_main, crew=self.crew_single)
        self.a_multi_main = TaskAssignment.objects.create(task=self.task_main, crew=self.crew_multi)
        self.a_multi_other = TaskAssignment.objects.create(task=self.task_other_open, crew=self.crew_multi)
        self.a_leave = TaskAssignment.objects.create(task=self.task_main, crew=self.crew_on_leave)

        self.client.post(
            reverse("unit:login"),
            data={"login_id": self.staff.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_finish_releases_single_crew_preserves_on_leave_and_multi_task_and_rolls_back_on_audit_error(self) -> None:
        url = reverse("unit:task_finish", kwargs={"task_id": self.task_main.task_id})

        # Simulated audit failure rolls back ALL task, assignment, and crew status updates (FR-075)
        with patch("unit.services.AuditLogEntry.objects.create", side_effect=DatabaseError("audit down")):
            fail = self.client.post(
                url,
                data={"actual_finish": "2026-05-11T15:30"},
                headers={"HX-Request": "true"},
                secure=True,
            )
        self.assertEqual(fail.status_code, 500)
        self.task_main.refresh_from_db()
        self.a_single.refresh_from_db()
        self.crew_single.refresh_from_db()
        self.assertEqual(self.task_main.status, Task.Status.IN_PROGRESS)
        self.assertIsNone(self.a_single.released_at)
        self.assertEqual(self.crew_single.status, CrewMember.Status.OCCUPIED)

        # Successful finish
        ok = self.client.post(
            url,
            data={"actual_finish": "2026-05-11T15:30"},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(ok.status_code, 200)
        for assignment in (self.a_single, self.a_multi_main, self.a_leave):
            assignment.refresh_from_db()
            self.assertIsNotNone(assignment.released_at)

        self.a_multi_other.refresh_from_db()
        self.assertIsNone(self.a_multi_other.released_at)

        self.crew_single.refresh_from_db()
        self.crew_multi.refresh_from_db()
        self.crew_on_leave.refresh_from_db()
        self.assertEqual(self.crew_single.status, CrewMember.Status.AVAILABLE)
        self.assertEqual(self.crew_multi.status, CrewMember.Status.OCCUPIED)
        self.assertEqual(self.crew_on_leave.status, CrewMember.Status.ON_LEAVE)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class Phase4DurationDelayFR081TC216Tests(TestCase):
    """TC-216 / FR-081: Phase 4 actualDurationDays and delayDays calculation, live open-task delay, and manual confirmation."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Unit#216!Pass"
        hashed = hash_passcode(self.passcode)
        self.office = Office.objects.create(name="Registrar Office")
        self.building = Building.objects.create(name="Weston Hall")
        self.requester = UserAccount.objects.create(
            login_id="REQ-216",
            given_name="Belen",
            family_name="Sy",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.staff = UserAccount.objects.create(
            login_id="SUP-216",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS Phase4 Unit 216",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.staff,
        )
        self.staff.unit = self.unit
        self.staff.save(update_fields=["unit"])

        self.sr = ServiceRequest.objects.create(
            request_number="SR-2026-21601",
            source=ServiceRequest.Source.WEB,
            room_number="108",
            details="Records vault dehumidifier drainage clog.",
            status=ServiceRequest.Status.PROCESSED,
            triage_priority=PriorityLevel.RED,
            target_completion_at=datetime(2026, 5, 10, 17, 0, tzinfo=MANILA_TZ),
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Clear records vault dehumidifier condensate drain.",
            priority_level=PriorityLevel.RED,
            planned_start=datetime(2026, 5, 9, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 10, 17, 0, tzinfo=MANILA_TZ),
            actual_start=datetime(2026, 5, 9, 9, 0, tzinfo=MANILA_TZ),
            status=Task.Status.IN_PROGRESS,
            request=self.sr,
        )
        self.client.post(
            reverse("unit:login"),
            data={"login_id": self.staff.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_live_delay_auto_calculation_manual_confirmation_inverted_400_and_audit_rollback(self) -> None:
        # Live delay while open: 26 hours past target_completion_at -> 2 days delay; 2 hours before target -> 0 days
        self.assertEqual(
            self.task.get_live_delay_days(now=datetime(2026, 5, 10, 15, 0, tzinfo=MANILA_TZ)),
            0,
        )
        self.assertEqual(
            self.task.get_live_delay_days(now=datetime(2026, 5, 11, 19, 0, tzinfo=MANILA_TZ)),
            2,
        )

        url = reverse("unit:task_tracking", kwargs={"task_id": self.task.task_id})
        get_resp = self.client.get(url, secure=True)
        self.assertEqual(get_resp.status_code, 200)

        # Inverted finish < start rejected with HTTP 400 and exact error message
        bad = self.client.post(
            url,
            data={
                "actual_start": "2026-05-11T14:00",
                "actual_finish": "2026-05-11T09:00",
            },
            secure=True,
        )
        self.assertEqual(bad.status_code, 400)
        self.assertIn(
            "Finish date and time cannot be before the start date and time.",
            bad.content.decode("utf-8"),
        )
        self.assertIn('aria-invalid="true"', bad.content.decode("utf-8"))

        # Auto-calculate when duration/delay fields left blank (48 hours = 2.00 days; 16 hours after target = 1 day delay)
        ok_auto = self.client.post(
            url,
            data={
                "actual_start": "2026-05-09T09:00",
                "actual_finish": "2026-05-11T09:00",
                "actual_duration_days": "",
                "delay_days": "",
                "reason": "Initial Phase 4 field log entry.",
            },
            secure=True,
        )
        self.assertEqual(ok_auto.status_code, 302)
        self.task.refresh_from_db()
        self.assertEqual(str(self.task.actual_duration_days), "2.00")
        self.assertEqual(self.task.delay_days, 1)

        # Simulated audit failure rolls back manual confirmation
        with patch("unit.services.AuditLogEntry.objects.create", side_effect=DatabaseError("audit down")):
            fail = self.client.post(
                url,
                data={
                    "actual_start": "2026-05-09T09:00",
                    "actual_finish": "2026-05-11T09:00",
                    "actual_duration_days": "1.75",
                    "delay_days": "0",
                    "reason": "Should roll back.",
                },
                secure=True,
            )
        self.assertEqual(fail.status_code, 500)
        self.task.refresh_from_db()
        self.assertEqual(str(self.task.actual_duration_days), "2.00")
        self.assertEqual(self.task.delay_days, 1)

        # Manual confirmation/adjustment by unit office persists and logs Task edit in UTC+08:00
        ok_manual = self.client.post(
            url,
            data={
                "actual_start": "2026-05-09T09:00",
                "actual_finish": "2026-05-11T09:00",
                "actual_duration_days": "1.75",
                "delay_days": "0",
                "reason": "Vault access restricted on Sunday; adjusted net working duration and zeroed delay.",
            },
            secure=True,
        )
        self.assertEqual(ok_manual.status_code, 302)
        self.task.refresh_from_db()
        self.assertEqual(str(self.task.actual_duration_days), "1.75")
        self.assertEqual(self.task.delay_days, 0)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.staff,
                request=self.sr,
                action=AuditLogEntry.Action.TASK_EDIT,
                reason="Vault access restricted on Sunday; adjusted net working duration and zeroed delay.",
            ).exists()
        )
