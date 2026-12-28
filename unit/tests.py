"""Unit tests for the Unit Operations Interface (IF-013, SRS v3.1)."""

from unittest.mock import patch

from django.core.cache import cache
from django.db import DatabaseError
from django.test import TestCase, override_settings
from django.urls import reverse

from core.auth import ACCESS_DENIED_MESSAGE, hash_passcode
from core.models import AuditLogEntry, Building, Office, ServiceRequest, Unit, UserAccount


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
