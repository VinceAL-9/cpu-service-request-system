"""Unit tests for the Requester user-class application (IF-002 / IF-003, TC-011, TC-012, TC-013, TC-014, TC-015, TC-017, TC-018)."""

from datetime import date, datetime, timedelta, timezone as dt_timezone
from decimal import Decimal
import html
from unittest.mock import patch

from django.core.cache import cache
from django.db import DatabaseError, IntegrityError
from django.http import HttpResponse
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from core.approvals import list_pending_requester_registrations
from core.auth import (
    ACCESS_DENIED_MESSAGE,
    SESSION_USER_ID_KEY,
    authenticate_user,
    hash_passcode,
    verify_passcode,
)
from core.models import (
    AuditLogEntry,
    Building,
    Notification,
    Office,
    PlumbingArea,
    RequestPhoto,
    ServiceRequest,
    Task,
    Unit,
    UserAccount,
)
from core.routing import generate_next_request_number
from requester.services import (
    AFFILIATION_REQUIRED_MESSAGE,
    AFFILIATION_TOO_LONG_MESSAGE,
    BUILDING_REQUIRED_MESSAGE,
    DETAILS_REQUIRED_MESSAGE,
    DETAILS_TOO_LONG_MESSAGE,
    DETAILS_TOO_SHORT_MESSAGE,
    DUPLICATE_FACULTY_ID_MESSAGE,
    FACULTY_ID_REQUIRED_MESSAGE,
    FACULTY_ID_TOO_LONG_MESSAGE,
    FULL_NAME_INVALID_MESSAGE,
    FULL_NAME_REQUIRED_MESSAGE,
    FULL_NAME_TOO_LONG_MESSAGE,
    JOB_TYPE_REQUIRED_MESSAGE,
    OFFICE_REQUIRED_MESSAGE,
    OTHER_CATEGORY_REQUIRED_MESSAGE,
    PASSCODE_LENGTH_MESSAGE,
    REGISTRATION_NOT_SUBMITTED_MESSAGE,
    REQUESTER_COOLDOWN_SECONDS,
    REQUESTER_PASSCODE_LENGTH,
    ROOM_NUMBER_REQUIRED_MESSAGE,
    ROOM_NUMBER_TOO_LONG_MESSAGE,
    STUDENT_EXCLUDED_MESSAGE,
    UNIT_REQUIRED_MESSAGE,
    WORK_CATEGORY_REQUIRED_MESSAGE,
    RequesterRegistrationError,
    ServiceRequestAccessError,
    ServiceRequestSubmissionError,
    get_requester_office,
    get_requester_service_request,
    list_requester_service_requests,
    register_requester,
    submit_pending_registration_for_vpa_approval,
    submit_service_request,
)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RequesterApplicationTests(TestCase):
    """Verify Requester routes, role isolation, and office-scoping services."""

    def setUp(self) -> None:
        self.requester_passcode = "ReqPass#2026!15"
        self.vpa_passcode = "Vpa#2026!Requester20"
        requester_passcode_hash = hash_passcode(self.requester_passcode)
        vpa_passcode_hash = hash_passcode(self.vpa_passcode)

        self.office = Office.objects.create(name="College of Arts and Sciences")
        self.requester = UserAccount.objects.create(
            login_id="req_app_01",
            full_name="Grace Bautista",
            passcode_hash=requester_passcode_hash,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.vpa = UserAccount.objects.create(
            login_id="vpa_req_test",
            full_name="Dr. Ramon Sy",
            passcode_hash=vpa_passcode_hash,
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.login_url = reverse("core:login")
        self.requester_dashboard_url = reverse("requester:dashboard")

    def test_requester_dashboard_renders_if003_for_requester_only(self) -> None:
        self.assertEqual(self.requester_dashboard_url, "/requester/")

        anon_resp = self.client.get(self.requester_dashboard_url, secure=True)
        self.assertEqual(anon_resp.status_code, 302)
        self.assertEqual(anon_resp["Location"], self.login_url)

        self.client.post(
            self.login_url,
            data={"login_id": self.requester.login_id, "passcode": self.requester_passcode},
            secure=True,
        )
        resp = self.client.get(self.requester_dashboard_url, secure=True)
        self.assertEqual(resp.status_code, 200)
        body = resp.content.decode("utf-8")
        self.assertIn("IF-003", body)
        self.assertNotIn("IF-001", body)
        self.assertNotIn("IF-002", body)

    def test_cross_role_access_to_requester_dashboard_is_denied_and_audited(self) -> None:
        self.client.post(
            self.login_url,
            data={"login_id": self.vpa.login_id, "passcode": self.vpa_passcode},
            secure=True,
        )
        resp = self.client.get(self.requester_dashboard_url, secure=True)
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.DENIED_ACCESS,
                user=self.vpa,
                new_value=self.requester_dashboard_url,
            ).exists()
        )

    def test_get_requester_office_enforces_requester_role(self) -> None:
        self.assertEqual(get_requester_office(self.requester), self.office)
        with self.assertRaises(PermissionError):
            get_requester_office(self.vpa)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RequesterRegistrationTests(TestCase):
    """Verify TC-011 requester registration (IF-002, FR-011, FR-012, DR-010..013, DR-063, DR-081..082, CON-004, BR-006, NFR-005)."""

    def setUp(self) -> None:
        self.register_url = reverse("requester:register")
        self.login_url = reverse("core:login")
        self.office = Office.objects.create(name="College of Engineering")
        self.other_office = Office.objects.create(name="College of Nursing")
        self.valid_passcode = "FacPasscode2026"  # exactly 15 characters
        self.assertEqual(len(self.valid_passcode), 15)

        self.existing_requester = UserAccount.objects.create(
            login_id="FAC-0001",
            full_name="Dr. Elena Santos",
            passcode_hash=hash_passcode("ExistingPass#15"),
            role=UserAccount.Role.REQUESTER,
            affiliation="Dean, College of Engineering",
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.vpa_user = UserAccount.objects.create(
            login_id="VPA-0001",
            full_name="Dr. Ramon Sy",
            passcode_hash=hash_passcode("VpaPasscode2026!1234"),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_staff_user = UserAccount.objects.create(
            login_id="UNIT-0001",
            full_name="Ana Reyes",
            passcode_hash=hash_passcode("UnitPass#15char"),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )

    def _valid_payload(self, **overrides: object) -> dict[str, object]:
        payload: dict[str, object] = {
            "login_id": "FAC-2026-001",
            "full_name": "Dr. Maria Clara-Reyes",
            "passcode": self.valid_passcode,
            "affiliation": "Faculty Member, Computer Science",
            "office": str(self.office.office_id),
            "privacy_consent": "on",
        }
        payload.update(overrides)
        return payload

    def test_get_register_screen_renders_if002_with_offices_and_no_cache(self) -> None:
        self.assertEqual(self.register_url, "/requester/register/")
        resp = self.client.get(self.register_url, secure=True)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("no-store", resp.get("Cache-Control", ""))
        body = resp.content.decode("utf-8")
        self.assertIn("IF-002", body)
        self.assertIn("College of Engineering", body)
        self.assertIn("College of Nursing", body)

    def test_tc011_valid_registration_creates_pending_requester_with_salted_hash(self) -> None:
        resp = self.client.post(
            self.register_url,
            data=self._valid_payload(),
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], self.register_url)

        account = UserAccount.objects.get(login_id="FAC-2026-001")
        self.assertEqual(account.full_name, "Dr. Maria Clara-Reyes")
        self.assertEqual(account.role, UserAccount.Role.REQUESTER)
        self.assertEqual(account.affiliation, "Faculty Member, Computer Science")
        self.assertEqual(account.account_status, UserAccount.AccountStatus.PENDING)
        self.assertTrue(account.is_active)
        self.assertEqual(account.office_id, self.office.office_id)
        self.assertIsNone(account.unit_id)
        self.assertIsNotNone(account.privacy_consent_at)

        # NFR-005: passcode stored exclusively as a salted cryptographic hash
        self.assertNotEqual(account.passcode_hash, self.valid_passcode)
        self.assertNotIn(self.valid_passcode, account.passcode_hash)
        self.assertTrue(verify_passcode(self.valid_passcode, account.passcode_hash))

        # Second account with identical passcode produces a distinct salted hash
        resp2 = self.client.post(
            self.register_url,
            data=self._valid_payload(login_id="FAC-2026-002", office=str(self.other_office.office_id)),
            secure=True,
        )
        self.assertEqual(resp2.status_code, 302)
        account2 = UserAccount.objects.get(login_id="FAC-2026-002")
        self.assertNotEqual(account.passcode_hash, account2.passcode_hash)

        # Registration does NOT log the user in, and PENDING accounts cannot authenticate (DR-013, CON-02)
        self.assertNotIn(SESSION_USER_ID_KEY, self.client.session)
        self.assertIsNone(authenticate_user("FAC-2026-001", self.valid_passcode))

    def test_tc011_denies_passcode_shorter_or_longer_than_15_characters(self) -> None:
        initial_count = UserAccount.objects.count()
        for bad_passcode in ("", "ShortPass12345", "TooLongPasscode1"):
            with self.subTest(passcode_len=len(bad_passcode)):
                resp = self.client.post(
                    self.register_url,
                    data=self._valid_payload(login_id="FAC-BAD-PW", passcode=bad_passcode),
                    secure=True,
                )
                self.assertEqual(resp.status_code, 400)
                body = resp.content.decode("utf-8")
                self.assertIn(PASSCODE_LENGTH_MESSAGE, body)
                if bad_passcode:
                    self.assertNotIn(bad_passcode, body)
                self.assertEqual(UserAccount.objects.count(), initial_count)
                self.assertFalse(UserAccount.objects.filter(login_id="FAC-BAD-PW").exists())

    def test_passcode_with_spaces_of_exact_15_characters_is_not_stripped(self) -> None:
        passcode_with_spaces = " FacPass 2026! "  # leading/trailing spaces, len == 15
        self.assertEqual(len(passcode_with_spaces), 15)
        resp = self.client.post(
            self.register_url,
            data=self._valid_payload(login_id="FAC-SPACE-PW", passcode=passcode_with_spaces),
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        account = UserAccount.objects.get(login_id="FAC-SPACE-PW")
        self.assertTrue(verify_passcode(passcode_with_spaces, account.passcode_hash))
        self.assertFalse(verify_passcode(passcode_with_spaces.strip(), account.passcode_hash))

    def test_dr010_full_name_validation_and_boundary(self) -> None:
        initial_count = UserAccount.objects.count()
        for idx, bad_name in enumerate(["", "   ", "Juan 123", "Ana@CPU", "---", "A" * 101]):
            with self.subTest(bad_name=bad_name):
                resp = self.client.post(
                    self.register_url,
                    data=self._valid_payload(login_id=f"FAC-NAME-{idx}", full_name=bad_name),
                    secure=True,
                )
                self.assertEqual(resp.status_code, 400)
                self.assertEqual(UserAccount.objects.count(), initial_count)

        # Boundary: 100 valid characters allowed
        boundary_name = "A" * 100
        resp = self.client.post(
            self.register_url,
            data=self._valid_payload(login_id="FAC-NAME-100", full_name=boundary_name),
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(UserAccount.objects.filter(login_id="FAC-NAME-100", full_name=boundary_name).exists())

    def test_dr011_faculty_id_validation_uniqueness_and_boundary(self) -> None:
        initial_count = UserAccount.objects.count()
        for bad_id in ("", "   ", "F" * 21):
            with self.subTest(bad_id=bad_id):
                resp = self.client.post(
                    self.register_url,
                    data=self._valid_payload(login_id=bad_id),
                    secure=True,
                )
                self.assertEqual(resp.status_code, 400)
                self.assertEqual(UserAccount.objects.count(), initial_count)

        # Duplicate exact & case-insensitive rejected with 409 without overwriting
        for dup_id in ("FAC-0001", "fac-0001"):
            with self.subTest(dup_id=dup_id):
                resp = self.client.post(
                    self.register_url,
                    data=self._valid_payload(login_id=dup_id, full_name="Impostor Name"),
                    secure=True,
                )
                self.assertEqual(resp.status_code, 409)
                self.assertIn(DUPLICATE_FACULTY_ID_MESSAGE, resp.content.decode("utf-8"))
                self.existing_requester.refresh_from_db()
                self.assertEqual(self.existing_requester.full_name, "Dr. Elena Santos")

        # Boundary: 20 characters accepted
        boundary_id = "F" * 20
        resp = self.client.post(
            self.register_url,
            data=self._valid_payload(login_id=boundary_id),
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(UserAccount.objects.filter(login_id=boundary_id).exists())

    def test_dr082_affiliation_and_con004_br006_student_exclusion(self) -> None:
        initial_count = UserAccount.objects.count()
        for bad_aff in ("", "   ", "A" * 101):
            with self.subTest(bad_aff=bad_aff):
                resp = self.client.post(
                    self.register_url,
                    data=self._valid_payload(login_id="FAC-BAD-AFF", affiliation=bad_aff),
                    secure=True,
                )
                self.assertEqual(resp.status_code, 400)
                self.assertEqual(UserAccount.objects.count(), initial_count)

        for student_aff in ("Student", "Undergraduate Student", "College Student", "BSCS pupil"):
            with self.subTest(student_aff=student_aff):
                resp = self.client.post(
                    self.register_url,
                    data=self._valid_payload(login_id="STU-001", affiliation=student_aff),
                    secure=True,
                )
                self.assertEqual(resp.status_code, 403)
                self.assertIn(STUDENT_EXCLUDED_MESSAGE, resp.content.decode("utf-8"))
                self.assertEqual(UserAccount.objects.count(), initial_count)

        # Authorized roles like "Senior Faculty Member" or "Department Head" succeed
        for idx, valid_aff in enumerate(("Senior Faculty Member", "Dean", "Department Head")):
            with self.subTest(valid_aff=valid_aff):
                resp = self.client.post(
                    self.register_url,
                    data=self._valid_payload(login_id=f"FAC-AUTH-{idx}", affiliation=valid_aff),
                    secure=True,
                )
                self.assertEqual(resp.status_code, 302)
                self.assertTrue(UserAccount.objects.filter(login_id=f"FAC-AUTH-{idx}").exists())

    def test_dr063_office_selection_required_and_must_exist(self) -> None:
        initial_count = UserAccount.objects.count()
        for bad_office in ("", "999999", "invalid"):
            with self.subTest(bad_office=bad_office):
                resp = self.client.post(
                    self.register_url,
                    data=self._valid_payload(login_id="FAC-NO-OFFICE", office=bad_office),
                    secure=True,
                )
                self.assertEqual(resp.status_code, 400)
                self.assertIn(OFFICE_REQUIRED_MESSAGE, resp.content.decode("utf-8"))
                self.assertEqual(UserAccount.objects.count(), initial_count)

    def test_role_and_status_tampering_in_post_body_is_ignored(self) -> None:
        resp = self.client.post(
            self.register_url,
            data=self._valid_payload(
                login_id="FAC-TAMPER",
                role=UserAccount.Role.VPA,
                account_status=UserAccount.AccountStatus.ACTIVE,
                is_active="false",
            ),
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        account = UserAccount.objects.get(login_id="FAC-TAMPER")
        self.assertEqual(account.role, UserAccount.Role.REQUESTER)
        self.assertEqual(account.account_status, UserAccount.AccountStatus.PENDING)
        self.assertTrue(account.is_active)

    def test_authenticated_users_on_register_route_are_redirected_or_denied(self) -> None:
        # Authenticated Requester is redirected to Requester dashboard
        self.client.post(
            self.login_url,
            data={"login_id": self.existing_requester.login_id, "passcode": "ExistingPass#15"},
            secure=True,
        )
        req_resp = self.client.get(self.register_url, secure=True)
        self.assertEqual(req_resp.status_code, 302)
        self.assertEqual(req_resp["Location"], reverse("requester:dashboard"))

        # Logout and log in as Unit Staff -> 403 Denied + audit entry
        self.client.post(reverse("core:logout"), secure=True)
        self.client.post(
            self.login_url,
            data={"login_id": self.unit_staff_user.login_id, "passcode": "UnitPass#15char"},
            secure=True,
        )
        unit_resp = self.client.get(self.register_url, secure=True)
        self.assertEqual(unit_resp.status_code, 403)
        self.assertEqual(unit_resp.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.DENIED_ACCESS,
                user=self.unit_staff_user,
                new_value=self.register_url,
            ).exists()
        )

    def test_fr012_database_error_returns_500_without_creating_account(self) -> None:
        with patch(
            "requester.services.UserAccount.objects.create",
            side_effect=DatabaseError("simulated DB failure"),
        ):
            resp = self.client.post(
                self.register_url,
                data=self._valid_payload(login_id="FAC-DB-ERR"),
                secure=True,
            )
        self.assertEqual(resp.status_code, 500)
        self.assertIn(REGISTRATION_NOT_SUBMITTED_MESSAGE, resp.content.decode("utf-8"))
        self.assertFalse(UserAccount.objects.filter(login_id="FAC-DB-ERR").exists())

    def test_service_layer_enforces_all_invariants_directly(self) -> None:
        # Unsaved / missing office rejected
        with self.assertRaises(RequesterRegistrationError) as ctx:
            register_requester(
                login_id="FAC-SVC-01",
                full_name="Prof. Jose Rizal",
                passcode=self.valid_passcode,
                affiliation="Faculty Member",
                office=Office(name="Unsaved Office"),
            )
        self.assertEqual(ctx.exception.error_code, "office_required")

        # Short passcode rejected
        with self.assertRaises(RequesterRegistrationError) as ctx_pw:
            register_requester(
                login_id="FAC-SVC-02",
                full_name="Prof. Jose Rizal",
                passcode="TooShort123",
                affiliation="Faculty Member",
                office=self.office,
            )
        self.assertEqual(ctx_pw.exception.error_code, "invalid_passcode_length")
        self.assertEqual(ctx_pw.exception.message, PASSCODE_LENGTH_MESSAGE)

        # Student affiliation rejected
        with self.assertRaises(RequesterRegistrationError) as ctx_stu:
            register_requester(
                login_id="FAC-SVC-03",
                full_name="Juan Student",
                passcode=self.valid_passcode,
                affiliation="BSIT Student",
                office=self.office,
            )
        self.assertEqual(ctx_stu.exception.error_code, "student_excluded")

        # Race condition IntegrityError mapped to duplicate_faculty_id
        with patch(
            "requester.services.UserAccount.objects.create",
            side_effect=IntegrityError("unique violation"),
        ):
            with self.assertRaises(RequesterRegistrationError) as ctx_dup:
                register_requester(
                    login_id="FAC-SVC-RACE",
                    full_name="Prof. Jose Rizal",
                    passcode=self.valid_passcode,
                    affiliation="Department Head",
                    office=self.office,
                )
        self.assertEqual(ctx_dup.exception.error_code, "duplicate_faculty_id")

        # Empty/too-long error constants referenced cleanly
        self.assertTrue(FACULTY_ID_REQUIRED_MESSAGE)
        self.assertTrue(FACULTY_ID_TOO_LONG_MESSAGE)
        self.assertTrue(FULL_NAME_REQUIRED_MESSAGE)
        self.assertTrue(FULL_NAME_TOO_LONG_MESSAGE)
        self.assertTrue(FULL_NAME_INVALID_MESSAGE)
        self.assertTrue(AFFILIATION_REQUIRED_MESSAGE)
        self.assertTrue(AFFILIATION_TOO_LONG_MESSAGE)
        self.assertFalse(UserAccount.objects.filter(login_id__startswith="FAC-SVC-").exists())


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RequesterVPAApprovalSubmissionTC012Tests(TestCase):
    """TC-012: Automatic submission of PENDING requester registrations to VPA approval list (FR-012, UC-08, UC-09)."""

    def setUp(self) -> None:
        cache.clear()
        self.register_url = reverse("requester:register")
        self.login_url = reverse("core:login")
        self.logout_url = reverse("core:logout")
        self.vpa_login_url = reverse("vpa:login")
        self.vpa_dashboard_url = reverse("vpa:dashboard")

        self.office = Office.objects.create(name="College of Business and Accountancy")
        self.vpa_passcode = "Vpa#2026!TC012Pass20"
        self.assertEqual(len(self.vpa_passcode), 20)
        self.vpa_user = UserAccount.objects.create(
            login_id="VPA-TC012",
            full_name="Dr. Ramon Sy",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.requester_passcode = "ReqPasscode2026"
        self.assertEqual(len(self.requester_passcode), 15)

    def tearDown(self) -> None:
        cache.clear()

    def _valid_payload(self, **overrides: object) -> dict[str, object]:
        payload: dict[str, object] = {
            "login_id": "FAC-TC012-01",
            "full_name": "Dean Roberto Cruz",
            "passcode": self.requester_passcode,
            "affiliation": "Dean, College of Business",
            "office": str(self.office.office_id),
            "privacy_consent": "on",
        }
        payload.update(overrides)
        return payload

    def test_tc012_pending_registration_populates_vpa_approval_list_end_to_end(self) -> None:
        reg_resp = self.client.post(
            self.register_url,
            data=self._valid_payload(),
            secure=True,
        )
        self.assertEqual(reg_resp.status_code, 302)
        self.assertEqual(reg_resp["Location"], self.register_url)

        account = UserAccount.objects.get(login_id="FAC-TC012-01")
        self.assertEqual(account.account_status, UserAccount.AccountStatus.PENDING)
        self.assertIn(account, list(list_pending_requester_registrations()))

        submission_audit = AuditLogEntry.objects.filter(
            action=AuditLogEntry.Action.STATUS_CHANGE,
            new_value=UserAccount.AccountStatus.PENDING,
            user=account,
        ).first()
        self.assertIsNotNone(submission_audit)

        # VPA logs in and sees the requester's registration details in IF-001 approval list
        vpa_login_resp = self.client.post(
            self.vpa_login_url,
            data={"passcode": self.vpa_passcode},
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(vpa_login_resp.status_code, 302)

        dash_resp = self.client.get(self.vpa_dashboard_url, secure=True)
        self.assertEqual(dash_resp.status_code, 200)
        body = dash_resp.content.decode("utf-8")
        self.assertIn("FAC-TC012-01", body)
        self.assertIn("Dean Roberto Cruz", body)
        self.assertIn("Dean, College of Business", body)
        self.assertIn("College of Business and Accountancy", body)
        self.assertIn("Pending", body)

        # VPA approves -> removed from pending queue and requester can now log in
        approve_url = reverse("vpa:requester_approve", kwargs={"user_id": account.user_id})
        approve_resp = self.client.post(approve_url, secure=True)
        self.assertEqual(approve_resp.status_code, 302)

        account.refresh_from_db()
        self.assertEqual(account.account_status, UserAccount.AccountStatus.ACTIVE)
        self.assertNotIn(account, list(list_pending_requester_registrations()))

        self.client.post(self.logout_url, secure=True)
        login_resp = self.client.post(
            self.login_url,
            data={"login_id": "FAC-TC012-01", "passcode": self.requester_passcode},
            secure=True,
        )
        self.assertEqual(login_resp.status_code, 302)
        self.assertEqual(login_resp["Location"], reverse("requester:dashboard"))

    def test_tc012_approval_list_failure_retains_pending_status_and_displays_exact_prompt(self) -> None:
        failure_targets = [
            ("requester.services.enqueue_pending_requester_for_vpa_approval", "FAC-TC012-FAIL-1"),
            ("core.approvals.AuditLogEntry.objects.create", "FAC-TC012-FAIL-2"),
        ]
        for target, login_id in failure_targets:
            with self.subTest(failure_target=target):
                with patch(target, side_effect=DatabaseError("simulated VPA queue failure")):
                    resp = self.client.post(
                        self.register_url,
                        data=self._valid_payload(login_id=login_id),
                        secure=True,
                    )

                self.assertEqual(resp.status_code, 500)
                self.assertIn(REGISTRATION_NOT_SUBMITTED_MESSAGE, resp.content.decode("utf-8"))

                account = UserAccount.objects.get(login_id=login_id)
                self.assertEqual(account.account_status, UserAccount.AccountStatus.PENDING)

                # Pending requester still cannot log in until VPA approves (CON-02)
                blocked_login = self.client.post(
                    self.login_url,
                    data={"login_id": login_id, "passcode": self.requester_passcode},
                    secure=True,
                )
                self.assertEqual(blocked_login.status_code, 401)

    def test_submit_pending_registration_service_layer_behaviors(self) -> None:
        pending_user = UserAccount.objects.create(
            login_id="FAC-TC012-SVC",
            full_name="Prof. Clara Lim",
            passcode_hash=hash_passcode(self.requester_passcode),
            role=UserAccount.Role.REQUESTER,
            affiliation="Faculty Member",
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
            office=self.office,
        )
        entry = submit_pending_registration_for_vpa_approval(pending_user)
        self.assertEqual(entry.action, AuditLogEntry.Action.STATUS_CHANGE)
        self.assertEqual(entry.new_value, UserAccount.AccountStatus.PENDING)
        self.assertIn(pending_user, list(list_pending_requester_registrations()))

        # DatabaseError keeps status PENDING and raises approval_queue_failed with exact message
        with patch(
            "core.approvals.AuditLogEntry.objects.create",
            side_effect=DatabaseError("queue write failed"),
        ):
            with self.assertRaises(RequesterRegistrationError) as ctx:
                submit_pending_registration_for_vpa_approval(pending_user)
        self.assertEqual(ctx.exception.error_code, "approval_queue_failed")
        self.assertEqual(ctx.exception.message, REGISTRATION_NOT_SUBMITTED_MESSAGE)
        pending_user.refresh_from_db()
        self.assertEqual(pending_user.account_status, UserAccount.AccountStatus.PENDING)

        # Invalid states (ACTIVE, REJECTED, non-Requester) rejected with invalid_state
        for account in (
            self.vpa_user,
            UserAccount.objects.create(
                login_id="FAC-TC012-ACT",
                full_name="Active User",
                passcode_hash=hash_passcode(self.requester_passcode),
                role=UserAccount.Role.REQUESTER,
                affiliation="Faculty Member",
                account_status=UserAccount.AccountStatus.ACTIVE,
                is_active=True,
                office=self.office,
            ),
            UserAccount.objects.create(
                login_id="FAC-TC012-REJ",
                full_name="Rejected User",
                passcode_hash=hash_passcode(self.requester_passcode),
                role=UserAccount.Role.REQUESTER,
                affiliation="Faculty Member",
                account_status=UserAccount.AccountStatus.REJECTED,
                rejection_reason="Not faculty",
                is_active=True,
                office=self.office,
            ),
        ):
            with self.subTest(account=account.login_id):
                with self.assertRaises(RequesterRegistrationError) as ctx_state:
                    submit_pending_registration_for_vpa_approval(account)
                self.assertEqual(ctx_state.exception.error_code, "invalid_state")


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RequesterLoginTC013Tests(TestCase):
    """TC-013: Requester login with faculty ID, 15-char passcode, ACTIVE status, and 5-second cooldown (FR-013, CON-002, NFR-005, NFR-010)."""

    def setUp(self) -> None:
        cache.clear()
        self.valid_passcode = "ReqPass#2026!15"
        self.assertEqual(len(self.valid_passcode), REQUESTER_PASSCODE_LENGTH)

        self.office = Office.objects.create(name="College of Education")
        self.active_requester = UserAccount.objects.create(
            login_id="FAC-TC013-ACT",
            full_name="Prof. Elena Cruz",
            passcode_hash=hash_passcode(self.valid_passcode),
            role=UserAccount.Role.REQUESTER,
            affiliation="Faculty Member",
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.pending_requester = UserAccount.objects.create(
            login_id="FAC-TC013-PEN",
            full_name="Prof. Mateo Lim",
            passcode_hash=hash_passcode(self.valid_passcode),
            role=UserAccount.Role.REQUESTER,
            affiliation="Faculty Member",
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
            office=self.office,
        )
        self.rejected_requester = UserAccount.objects.create(
            login_id="FAC-TC013-REJ",
            full_name="Prof. Sofia Tan",
            passcode_hash=hash_passcode(self.valid_passcode),
            role=UserAccount.Role.REQUESTER,
            affiliation="Faculty Member",
            account_status=UserAccount.AccountStatus.REJECTED,
            rejection_reason="Unverified faculty ID",
            is_active=True,
            office=self.office,
        )
        self.inactive_requester = UserAccount.objects.create(
            login_id="FAC-TC013-OFF",
            full_name="Prof. Marco Diaz",
            passcode_hash=hash_passcode(self.valid_passcode),
            role=UserAccount.Role.REQUESTER,
            affiliation="Faculty Member",
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=False,
            office=self.office,
        )
        self.vpa_passcode = "Vpa#2026!TC013Pass20"
        self.vpa_user = UserAccount.objects.create(
            login_id="VPA-TC013",
            full_name="Dr. Ramon Sy",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_passcode = "UnitPass#202615"
        self.unit_staff = UserAccount.objects.create(
            login_id="UNIT-TC013",
            full_name="Ana Reyes",
            passcode_hash=hash_passcode(self.unit_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )

        self.requester_login_url = reverse("requester:login")
        self.requester_dashboard_url = reverse("requester:dashboard")
        self.core_login_url = reverse("core:login")
        self.logout_url = reverse("core:logout")

    def tearDown(self) -> None:
        cache.clear()

    def _submit_login(self, login_id: str, passcode: str) -> HttpResponse:
        return self.client.post(
            self.requester_login_url,
            data={"login_id": login_id, "passcode": passcode},
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )

    def test_tc013_active_requester_authenticates_and_opens_requester_interface(self) -> None:
        self.assertEqual(self.requester_login_url, "/requester/login/")
        self.assertEqual(self.requester_dashboard_url, "/requester/")

        get_resp = self.client.get(self.requester_login_url, secure=True)
        self.assertEqual(get_resp.status_code, 200)
        self.assertIn("no-store", get_resp.get("Cache-Control", ""))
        self.assertIn("IF-002", get_resp.content.decode("utf-8"))

        login_resp = self._submit_login(self.active_requester.login_id, self.valid_passcode)
        self.assertEqual(login_resp.status_code, 302)
        self.assertEqual(login_resp["Location"], self.requester_dashboard_url)
        self.assertEqual(
            self.client.session.get(SESSION_USER_ID_KEY),
            self.active_requester.user_id,
        )

        dashboard_resp = self.client.get(
            self.requester_dashboard_url,
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(dashboard_resp.status_code, 200)
        self.assertIn("IF-003", dashboard_resp.content.decode("utf-8"))

        revisit_resp = self.client.get(self.requester_login_url, secure=True)
        self.assertEqual(revisit_resp.status_code, 302)
        self.assertEqual(revisit_resp["Location"], self.requester_dashboard_url)

    def test_tc013_wrong_passcode_lengths_deny_and_enforce_5s_cooldown(self) -> None:
        for bad_passcode in ("", "ShortPass12345", "TooLongPasscode1"):
            with self.subTest(passcode_len=len(bad_passcode)):
                self.client.post(self.logout_url, secure=True)
                cache.clear()
                t0 = timezone.now()
                with patch("requester.services.timezone.now", return_value=t0):
                    resp = self._submit_login(self.active_requester.login_id, bad_passcode)
                    self.assertEqual(resp.status_code, 401)
                    self.assertEqual(resp.headers.get("Retry-After"), str(REQUESTER_COOLDOWN_SECONDS))
                    if bad_passcode:
                        self.assertNotIn(bad_passcode, resp.content.decode("utf-8"))

                    blocked = self._submit_login(self.active_requester.login_id, self.valid_passcode)
                    self.assertEqual(blocked.status_code, 429)
                    self.assertEqual(blocked.headers.get("Retry-After"), str(REQUESTER_COOLDOWN_SECONDS))

                with patch(
                    "requester.services.timezone.now",
                    return_value=t0 + timedelta(seconds=REQUESTER_COOLDOWN_SECONDS),
                ):
                    allowed = self._submit_login(self.active_requester.login_id, self.valid_passcode)
                    self.assertEqual(allowed.status_code, 302)
                    self.assertEqual(allowed["Location"], self.requester_dashboard_url)

    def test_tc013_mismatched_15_char_passcode_denies_audits_and_enforces_5s_cooldown(self) -> None:
        wrong_15_char = "Wrong15CharPass"
        self.assertEqual(len(wrong_15_char), REQUESTER_PASSCODE_LENGTH)

        t0 = timezone.now()
        before_audit = AuditLogEntry.objects.filter(
            action=AuditLogEntry.Action.DENIED_ACCESS,
            user=self.active_requester,
        ).count()

        with patch("requester.services.timezone.now", return_value=t0):
            resp = self._submit_login(self.active_requester.login_id, wrong_15_char)
            self.assertEqual(resp.status_code, 401)
            self.assertEqual(resp.headers.get("Retry-After"), str(REQUESTER_COOLDOWN_SECONDS))
            self.assertNotIn(wrong_15_char, resp.content.decode("utf-8"))

        self.assertEqual(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.DENIED_ACCESS,
                user=self.active_requester,
            ).count(),
            before_audit + 1,
        )

        with patch("requester.services.timezone.now", return_value=t0 + timedelta(seconds=4)):
            still_blocked = self._submit_login(self.active_requester.login_id, self.valid_passcode)
            self.assertEqual(still_blocked.status_code, 429)
            self.assertEqual(still_blocked.headers.get("Retry-After"), "1")

        with patch(
            "requester.services.timezone.now",
            return_value=t0 + timedelta(seconds=REQUESTER_COOLDOWN_SECONDS),
        ):
            allowed = self._submit_login(self.active_requester.login_id, self.valid_passcode)
            self.assertEqual(allowed.status_code, 302)
            self.assertEqual(allowed["Location"], self.requester_dashboard_url)

    def test_tc013_nonexistent_faculty_id_denies_and_enforces_5s_cooldown(self) -> None:
        t0 = timezone.now()
        with patch("requester.services.timezone.now", return_value=t0):
            resp = self._submit_login("NONEXISTENT-999", self.valid_passcode)
            self.assertEqual(resp.status_code, 401)
            self.assertEqual(resp.headers.get("Retry-After"), str(REQUESTER_COOLDOWN_SECONDS))

            blocked = self._submit_login("NONEXISTENT-999", self.valid_passcode)
            self.assertEqual(blocked.status_code, 429)
            self.assertEqual(blocked.headers.get("Retry-After"), str(REQUESTER_COOLDOWN_SECONDS))

        with patch(
            "requester.services.timezone.now",
            return_value=t0 + timedelta(seconds=REQUESTER_COOLDOWN_SECONDS),
        ):
            after_cooldown = self._submit_login("NONEXISTENT-999", self.valid_passcode)
            self.assertEqual(after_cooldown.status_code, 401)
            self.assertEqual(after_cooldown.headers.get("Retry-After"), str(REQUESTER_COOLDOWN_SECONDS))

    def test_tc013_pending_rejected_and_deactivated_requesters_are_denied_with_cooldown(self) -> None:
        for account in (self.pending_requester, self.rejected_requester, self.inactive_requester):
            with self.subTest(login_id=account.login_id, status=account.account_status, is_active=account.is_active):
                cache.clear()
                t0 = timezone.now()
                before_audit = AuditLogEntry.objects.filter(
                    action=AuditLogEntry.Action.DENIED_ACCESS,
                    user=account,
                ).count()

                with patch("requester.services.timezone.now", return_value=t0):
                    resp = self._submit_login(account.login_id, self.valid_passcode)
                    self.assertEqual(resp.status_code, 401)
                    self.assertEqual(resp.headers.get("Retry-After"), str(REQUESTER_COOLDOWN_SECONDS))
                    self.assertNotIn(SESSION_USER_ID_KEY, self.client.session)

                    blocked = self._submit_login(account.login_id, self.valid_passcode)
                    self.assertEqual(blocked.status_code, 429)
                    self.assertEqual(blocked.headers.get("Retry-After"), str(REQUESTER_COOLDOWN_SECONDS))

                self.assertEqual(
                    AuditLogEntry.objects.filter(
                        action=AuditLogEntry.Action.DENIED_ACCESS,
                        user=account,
                    ).count(),
                    before_audit + 1,
                )

    def test_tc013_role_isolation_on_requester_login_route(self) -> None:
        # Non-Requester credentials submitted on /requester/login/ are denied with cooldown
        for non_req_id, non_req_pw in (
            (self.vpa_user.login_id, self.vpa_passcode),
            (self.unit_staff.login_id, self.unit_passcode),
        ):
            with self.subTest(non_req_id=non_req_id):
                cache.clear()
                resp = self._submit_login(non_req_id, non_req_pw)
                self.assertEqual(resp.status_code, 401)
                self.assertEqual(resp.headers.get("Retry-After"), str(REQUESTER_COOLDOWN_SECONDS))
                self.assertNotIn(SESSION_USER_ID_KEY, self.client.session)

        # Authenticated VPA or Unit Staff visiting /requester/login/ receives 403 Access denied + audit
        self.client.post(
            self.core_login_url,
            data={"login_id": self.unit_staff.login_id, "passcode": self.unit_passcode},
            secure=True,
        )
        denied = self.client.get(self.requester_login_url, secure=True)
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.DENIED_ACCESS,
                user=self.unit_staff,
                new_value=self.requester_login_url,
            ).exists()
        )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RequesterDashboardTC014Tests(TestCase):
    """TC-014: Logged-in requester views own submitted requests with complete details/statuses or empty list (FR-014, FR-018, BR-011, BR-018)."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "ReqPass#2026!15"
        self.vpa_passcode = "Vpa#2026!TC014Pass20"
        passcode_hash = hash_passcode(self.passcode)

        self.office = Office.objects.create(name="College of Computer Studies")
        self.other_office = Office.objects.create(name="College of Law")
        self.building = Building.objects.create(
            name="Uy Building",
            plumbing_area=PlumbingArea.A,
        )
        self.supervisor = UserAccount.objects.create(
            login_id="SUP-TC014",
            full_name="Engr. Noel Garcia",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            request_form_details="Standard FMS maintenance intake form.",
            supervisor=self.supervisor,
        )
        self.requester = UserAccount.objects.create(
            login_id="FAC-TC014-01",
            full_name="Prof. Liza Mendoza",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.REQUESTER,
            affiliation="Faculty Member",
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.empty_requester = UserAccount.objects.create(
            login_id="FAC-TC014-02",
            full_name="Prof. Marco Villanueva",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.REQUESTER,
            affiliation="Department Head",
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.other_office,
        )
        self.vpa = UserAccount.objects.create(
            login_id="VPA-TC014",
            full_name="Dr. Ramon Sy",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.login_url = reverse("requester:login")
        self.dashboard_url = reverse("requester:dashboard")

    def tearDown(self) -> None:
        cache.clear()

    def _login_requester(self, login_id: str) -> None:
        resp = self.client.post(
            self.login_url,
            data={"login_id": login_id, "passcode": self.passcode},
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(resp.status_code, 302)

    def test_tc014_requester_views_all_own_requests_with_complete_details_and_statuses(self) -> None:
        now = timezone.now()
        sr_submitted = ServiceRequest.objects.create(
            request_number="SR-2026-00101",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Leaking faucet in faculty lounge sink.",
            room_number="UB-201",
            source=ServiceRequest.Source.WEB,
            is_emergency=False,
            status=ServiceRequest.Status.SUBMITTED,
            submitted_at=now - timedelta(hours=3),
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        sr_processed = ServiceRequest.objects.create(
            request_number="SR-2026-00102",
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPLACEMENT,
            details="Broken cabinet hinges in laboratory room.",
            room_number="UB-305",
            source=ServiceRequest.Source.WEB,
            is_emergency=False,
            status=ServiceRequest.Status.PROCESSED,
            submitted_at=now - timedelta(hours=2),
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        Task.objects.create(
            description="Replace cabinet hinges",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("1200.00"),
            planned_start=date(2026, 12, 3),
            planned_end=date(2026, 12, 4),
            status=Task.Status.IN_PROGRESS,
            request=sr_processed,
        )
        RequestPhoto.objects.create(
            file_type=RequestPhoto.FileType.JPG,
            file_size_kb=256,
            image_url="https://example.com/photo1.jpg",
            request=sr_processed,
        )
        sr_declined = ServiceRequest.objects.create(
            request_number="SR-2026-00103",
            job_type=ServiceRequest.JobType.OFFICE_RENOVATION,
            work_category=ServiceRequest.WorkCategory.OTHERS,
            other_category_text="Partition realignment",
            details="Requesting full office partition reconfiguration.",
            room_number="UB-102",
            source=ServiceRequest.Source.WEB,
            is_emergency=False,
            status=ServiceRequest.Status.DECLINED,
            decline_reason="Deferred to next fiscal quarter.",
            submitted_at=now - timedelta(hours=1),
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        # Another requester's request must NEVER appear (FR-018, BR-18)
        ServiceRequest.objects.create(
            request_number="SR-2026-00999",
            job_type=ServiceRequest.JobType.REPAINTING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Repaint hallway near moot court.",
            room_number="CL-101",
            status=ServiceRequest.Status.SUBMITTED,
            requester=self.empty_requester,
            office=self.other_office,
            building=self.building,
            unit=self.unit,
        )

        self._login_requester(self.requester.login_id)
        with self.assertNumQueries(6):
            resp = self.client.get(
                self.dashboard_url,
                secure=True,
                headers={"X-Forwarded-Proto": "https"},
            )

        self.assertEqual(resp.status_code, 200)
        self.assertIn("no-store", resp.get("Cache-Control", ""))
        body = resp.content.decode("utf-8")
        self.assertIn("IF-003", body)
        self.assertNotIn("IF-001", body)
        self.assertNotIn("IF-002", body)

        for req in (sr_submitted, sr_processed, sr_declined):
            self.assertIn(req.request_number, body)
            self.assertIn(req.job_type, body)
            self.assertIn(req.work_category, body)
            self.assertIn(req.details, body)
            self.assertIn(req.room_number, body)
            self.assertIn(req.status, body)

        self.assertIn("Uy Building", body)
        self.assertIn("College of Computer Studies", body)
        self.assertIn("Facilities Maintenance and Services", body)
        self.assertIn("Not yet converted", body)
        self.assertIn("In Progress", body)
        self.assertIn("Partition realignment", body)
        self.assertIn("Deferred to next fiscal quarter.", body)
        self.assertIn("Photos: 1", body)
        self.assertNotIn("SR-2026-00999", body)
        self.assertNotIn("Repaint hallway near moot court.", body)

    def test_tc014_empty_request_list_keeps_interface_layout_intact(self) -> None:
        ServiceRequest.objects.create(
            request_number="SR-2026-00888",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Other requester request that must stay hidden.",
            room_number="UB-110",
            status=ServiceRequest.Status.SUBMITTED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )

        self._login_requester(self.empty_requester.login_id)
        resp = self.client.get(
            self.dashboard_url,
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("no-store", resp.get("Cache-Control", ""))
        body = resp.content.decode("utf-8")
        self.assertIn("IF-003", body)
        self.assertNotIn("IF-001", body)
        self.assertNotIn("IF-002", body)
        self.assertIn("My Submitted Service Requests", body)
        self.assertIn("No service requests submitted yet.", body)
        self.assertIn("Log Out", body)
        self.assertNotIn("SR-2026-00888", body)

    def test_tc014_pagination_and_service_role_enforcement(self) -> None:
        now = timezone.now()
        for idx in range(1, 4):
            ServiceRequest.objects.create(
                request_number=f"SR-2026-0020{idx}",
                job_type=ServiceRequest.JobType.CARPENTRY,
                work_category=ServiceRequest.WorkCategory.REPAIR,
                details=f"Repair chair set number {idx} in room.",
                room_number=f"UB-40{idx}",
                status=ServiceRequest.Status.SUBMITTED,
                submitted_at=now + timedelta(minutes=idx),
                requester=self.requester,
                office=self.office,
                building=self.building,
                unit=self.unit,
            )

        self._login_requester(self.requester.login_id)
        page1 = self.client.get(
            f"{self.dashboard_url}?page=1&page_size=2",
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(page1.status_code, 200)
        body1 = page1.content.decode("utf-8")
        self.assertIn("SR-2026-00203", body1)
        self.assertIn("SR-2026-00202", body1)
        self.assertNotIn("SR-2026-00201", body1)
        self.assertIn("Page 1 of 2 (3 total)", body1)

        page2 = self.client.get(
            f"{self.dashboard_url}?page=2&page_size=2",
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(page2.status_code, 200)
        body2 = page2.content.decode("utf-8")
        self.assertIn("SR-2026-00201", body2)
        self.assertIn("Page 2 of 2 (3 total)", body2)

        # Invalid/oversized query params clamp or fall back safely
        invalid_params = self.client.get(
            f"{self.dashboard_url}?page=abc&page_size=99999",
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(invalid_params.status_code, 200)

        with self.assertRaises(PermissionError):
            list_requester_service_requests(self.vpa)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class ServiceRequestSubmissionTC015Tests(TestCase):
    """TC-015: Authenticated requester submits a service request with standardized validation and field highlighting (FR-015, UC-01, DR-021..025, DR-030, DR-065..067, BR-003)."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "ReqPass#2026!15"
        self.vpa_passcode = "Vpa#2026!TC015Pass20"
        passcode_hash = hash_passcode(self.passcode)
        vpa_passcode_hash = hash_passcode(self.vpa_passcode)

        self.office = Office.objects.create(name="College of Arts and Sciences")
        self.other_office = Office.objects.create(name="College of Theology")
        self.building = Building.objects.create(
            name="Roblee Science Hall",
            plumbing_area=PlumbingArea.B,
        )
        self.supervisor = UserAccount.objects.create(
            login_id="SUP-TC015",
            full_name="Engr. Mario Lopez",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            request_form_details="Standard FMS maintenance intake form.",
            supervisor=self.supervisor,
        )
        self.requester = UserAccount.objects.create(
            login_id="FAC-TC015-01",
            full_name="Dean Evelyn Chua",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.REQUESTER,
            affiliation="Dean, College of Arts and Sciences",
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.other_requester = UserAccount.objects.create(
            login_id="FAC-TC015-02",
            full_name="Prof. Victor Ong",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.REQUESTER,
            affiliation="Faculty Member",
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.other_office,
        )
        self.vpa = UserAccount.objects.create(
            login_id="VPA-TC015",
            full_name="Dr. Ramon Sy",
            passcode_hash=vpa_passcode_hash,
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.login_url = reverse("requester:login")
        self.core_login_url = reverse("core:login")
        self.dashboard_url = reverse("requester:dashboard")
        self.create_url = reverse("requester:request_create")

    def tearDown(self) -> None:
        cache.clear()

    def _login_requester(self) -> None:
        resp = self.client.post(
            self.login_url,
            data={"login_id": self.requester.login_id, "passcode": self.passcode},
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(resp.status_code, 302)

    def _valid_payload(self, **overrides: object) -> dict[str, object]:
        payload: dict[str, object] = {
            "unit": str(self.unit.unit_id),
            "job_type": ServiceRequest.JobType.PLUMBING,
            "work_category": ServiceRequest.WorkCategory.REPAIR,
            "other_category_text": "",
            "details": "Leaking overhead pipe near second floor restroom sink.",
            "room_number": "RSH-204",
            "office": str(self.office.office_id),
            "building": str(self.building.building_id),
        }
        payload.update(overrides)
        return payload

    def test_tc015_valid_submission_saves_all_fields_and_renders_on_dashboard(self) -> None:
        self.assertEqual(self.create_url, "/requester/requests/new/")
        self._login_requester()

        get_resp = self.client.get(
            self.create_url,
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(get_resp.status_code, 200)
        self.assertIn("no-store", get_resp.get("Cache-Control", ""))
        get_body = get_resp.content.decode("utf-8")
        self.assertIn("IF-003", get_body)
        self.assertNotIn("IF-001", get_body)
        self.assertNotIn("IF-002", get_body)

        before_submit = timezone.now()
        post_resp = self.client.post(
            self.create_url,
            data=self._valid_payload(),
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        after_submit = timezone.now()
        self.assertEqual(post_resp.status_code, 302)
        self.assertEqual(post_resp["Location"], self.dashboard_url)

        self.assertEqual(ServiceRequest.objects.count(), 1)
        sr = ServiceRequest.objects.get()
        expected_prefix = f"SR-{sr.submitted_at.year}-00001"
        self.assertEqual(sr.request_number, expected_prefix)
        self.assertEqual(sr.unit_id, self.unit.unit_id)
        self.assertEqual(sr.job_type, ServiceRequest.JobType.PLUMBING)
        self.assertEqual(sr.work_category, ServiceRequest.WorkCategory.REPAIR)
        self.assertEqual(sr.other_category_text, "")
        self.assertEqual(sr.details, "Leaking overhead pipe near second floor restroom sink.")
        self.assertEqual(sr.room_number, "RSH-204")
        self.assertEqual(sr.office_id, self.office.office_id)
        self.assertEqual(sr.building_id, self.building.building_id)
        self.assertEqual(sr.requester_id, self.requester.user_id)
        self.assertEqual(sr.source, ServiceRequest.Source.WEB)
        self.assertFalse(sr.is_emergency)
        self.assertEqual(sr.status, ServiceRequest.Status.SUBMITTED)
        self.assertGreaterEqual(sr.submitted_at, before_submit - timedelta(seconds=1))
        self.assertLessEqual(sr.submitted_at, after_submit + timedelta(seconds=1))

        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.STATUS_CHANGE,
                new_value=ServiceRequest.Status.SUBMITTED,
                user=self.requester,
                request=sr,
            ).exists()
        )

        dash_resp = self.client.get(self.dashboard_url, secure=True)
        self.assertEqual(dash_resp.status_code, 200)
        dash_body = dash_resp.content.decode("utf-8")
        self.assertIn(sr.request_number, dash_body)
        self.assertIn("RSH-204", dash_body)
        self.assertIn("Roblee Science Hall", dash_body)

    def test_tc015_all_job_types_and_others_work_category_rules(self) -> None:
        self._login_requester()

        for idx, job_type in enumerate(ServiceRequest.JobType.values, start=1):
            with self.subTest(job_type=job_type):
                resp = self.client.post(
                    self.create_url,
                    data=self._valid_payload(
                        job_type=job_type,
                        work_category=ServiceRequest.WorkCategory.INSTALLATION,
                        other_category_text="Should be cleared",
                    ),
                    secure=True,
                )
                self.assertEqual(resp.status_code, 302)
                sr = ServiceRequest.objects.order_by("-request_id").first()
                assert sr is not None
                self.assertEqual(sr.job_type, job_type)
                self.assertEqual(sr.other_category_text, "")
                self.assertEqual(ServiceRequest.objects.count(), idx)

        # Others without other_category_text fails and highlights other_category_text
        before_count = ServiceRequest.objects.count()
        bad_others = self.client.post(
            self.create_url,
            data=self._valid_payload(
                work_category=ServiceRequest.WorkCategory.OTHERS,
                other_category_text="   ",
            ),
            secure=True,
        )
        self.assertEqual(bad_others.status_code, 400)
        self.assertEqual(ServiceRequest.objects.count(), before_count)
        bad_body = bad_others.content.decode("utf-8")
        self.assertIn(OTHER_CATEGORY_REQUIRED_MESSAGE, html.unescape(bad_body))
        self.assertIn('id="id_other_category_text_error"', bad_body)

        # Others with non-empty text succeeds
        good_others = self.client.post(
            self.create_url,
            data=self._valid_payload(
                work_category=ServiceRequest.WorkCategory.OTHERS,
                other_category_text="Waterproofing ceiling",
            ),
            secure=True,
        )
        self.assertEqual(good_others.status_code, 302)
        latest = ServiceRequest.objects.order_by("-request_id").first()
        assert latest is not None
        self.assertEqual(latest.work_category, ServiceRequest.WorkCategory.OTHERS)
        self.assertEqual(latest.other_category_text, "Waterproofing ceiling")

        # Invalid job_type / work_category choices rejected
        for field_name, bad_val, expected_msg in (
            ("job_type", "Electrical", JOB_TYPE_REQUIRED_MESSAGE),
            ("work_category", "Demolition", WORK_CATEGORY_REQUIRED_MESSAGE),
        ):
            with self.subTest(field_name=field_name):
                resp = self.client.post(
                    self.create_url,
                    data=self._valid_payload(**{field_name: bad_val}),
                    secure=True,
                )
                self.assertEqual(resp.status_code, 400)
                self.assertIn(expected_msg, resp.content.decode("utf-8"))

    def test_tc015_empty_required_fields_and_short_details_reject_and_highlight(self) -> None:
        self._login_requester()

        # All required fields empty -> 400, nothing saved, every required field highlighted
        empty_resp = self.client.post(
            self.create_url,
            data={
                "unit": "",
                "job_type": "",
                "work_category": "",
                "other_category_text": "",
                "details": "",
                "room_number": "",
                "office": "",
                "building": "",
            },
            secure=True,
        )
        self.assertEqual(empty_resp.status_code, 400)
        self.assertEqual(ServiceRequest.objects.count(), 0)
        empty_body = empty_resp.content.decode("utf-8")
        for field_name, msg in (
            ("unit", UNIT_REQUIRED_MESSAGE),
            ("job_type", JOB_TYPE_REQUIRED_MESSAGE),
            ("work_category", WORK_CATEGORY_REQUIRED_MESSAGE),
            ("details", DETAILS_REQUIRED_MESSAGE),
            ("room_number", ROOM_NUMBER_REQUIRED_MESSAGE),
            ("office", OFFICE_REQUIRED_MESSAGE),
            ("building", BUILDING_REQUIRED_MESSAGE),
        ):
            with self.subTest(missing_field=field_name):
                self.assertIn(msg, empty_body)
                self.assertIn(f'id="id_{field_name}_error"', empty_body)
                self.assertIn(f'aria-describedby="id_{field_name}_error"', empty_body)

        self.assertIn('data-invalid="true"', empty_body)
        self.assertIn('aria-invalid="true"', empty_body)

        # Details under 10 chars (9 chars and whitespace-padded 5 chars) rejected, highlights details, preserves rest
        for short_details in ("123456789", "   short   "):
            with self.subTest(short_details=short_details):
                resp = self.client.post(
                    self.create_url,
                    data=self._valid_payload(details=short_details, room_number="RSH-309"),
                    secure=True,
                )
                self.assertEqual(resp.status_code, 400)
                self.assertEqual(ServiceRequest.objects.count(), 0)
                body = resp.content.decode("utf-8")
                self.assertIn(DETAILS_TOO_SHORT_MESSAGE, body)
                self.assertIn('id="id_details_error"', body)
                self.assertIn("RSH-309", body)

        # Too long details (1001) and room_number (21) rejected
        too_long_details = self.client.post(
            self.create_url,
            data=self._valid_payload(details="D" * 1001),
            secure=True,
        )
        self.assertEqual(too_long_details.status_code, 400)
        self.assertIn(DETAILS_TOO_LONG_MESSAGE, too_long_details.content.decode("utf-8"))

        too_long_room = self.client.post(
            self.create_url,
            data=self._valid_payload(room_number="R" * 21),
            secure=True,
        )
        self.assertEqual(too_long_room.status_code, 400)
        self.assertIn(ROOM_NUMBER_TOO_LONG_MESSAGE, too_long_room.content.decode("utf-8"))
        self.assertEqual(ServiceRequest.objects.count(), 0)

        # Exact boundaries: 10-char details and 1000-char details succeed
        for exact_details in ("A" * 10, "B" * 1000):
            with self.subTest(details_len=len(exact_details)):
                ok_resp = self.client.post(
                    self.create_url,
                    data=self._valid_payload(details=exact_details),
                    secure=True,
                )
                self.assertEqual(ok_resp.status_code, 302)

    def test_tc015_tampering_resistance_sequential_numbering_and_role_guards(self) -> None:
        # Unauthenticated redirects to login
        anon_resp = self.client.get(self.create_url, secure=True)
        self.assertEqual(anon_resp.status_code, 302)
        self.assertEqual(anon_resp["Location"], self.core_login_url)

        # Non-Requester (VPA) denied with 403 + DENIED_ACCESS audit log
        self.client.post(
            self.core_login_url,
            data={"login_id": self.vpa.login_id, "passcode": self.vpa_passcode},
            secure=True,
        )
        forbidden = self.client.get(self.create_url, secure=True)
        self.assertEqual(forbidden.status_code, 403)
        self.assertEqual(forbidden.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.DENIED_ACCESS,
                user=self.vpa,
                new_value=self.create_url,
            ).exists()
        )
        self.client.post(reverse("core:logout"), secure=True)

        # Tampered POST fields are ignored and sequential numbering increments
        self._login_requester()
        resp1 = self.client.post(
            self.create_url,
            data=self._valid_payload(
                requester=str(self.other_requester.user_id),
                status=ServiceRequest.Status.PROCESSED,
                source=ServiceRequest.Source.PHONE,
                is_emergency="true",
                request_number="SR-1999-99999",
            ),
            secure=True,
        )
        self.assertEqual(resp1.status_code, 302)
        resp2 = self.client.post(
            self.create_url,
            data=self._valid_payload(),
            secure=True,
        )
        self.assertEqual(resp2.status_code, 302)

        requests = list(ServiceRequest.objects.order_by("request_id"))
        self.assertEqual(len(requests), 2)
        self.assertEqual(requests[0].requester_id, self.requester.user_id)
        self.assertEqual(requests[0].status, ServiceRequest.Status.SUBMITTED)
        self.assertEqual(requests[0].source, ServiceRequest.Source.WEB)
        self.assertFalse(requests[0].is_emergency)
        self.assertTrue(requests[0].request_number.endswith("-00001"))
        self.assertTrue(requests[1].request_number.endswith("-00002"))

    def test_tc015_service_layer_rejects_non_requester_and_inactive_accounts(self) -> None:
        with self.assertRaises(PermissionError):
            submit_service_request(
                requester=self.vpa,
                unit=self.unit,
                job_type=ServiceRequest.JobType.CARPENTRY,
                work_category=ServiceRequest.WorkCategory.REPAIR,
                details="Valid details of sufficient length.",
                room_number="101",
                office=self.office,
                building=self.building,
            )

        pending_req = UserAccount.objects.create(
            login_id="FAC-TC015-PEND",
            full_name="Pending User",
            passcode_hash=hash_passcode(self.passcode),
            role=UserAccount.Role.REQUESTER,
            affiliation="Faculty Member",
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
            office=self.office,
        )
        with self.assertRaises(ServiceRequestSubmissionError) as ctx:
            submit_service_request(
                requester=pending_req,
                unit=self.unit,
                job_type=ServiceRequest.JobType.CARPENTRY,
                work_category=ServiceRequest.WorkCategory.REPAIR,
                details="Valid details of sufficient length.",
                room_number="101",
                office=self.office,
                building=self.building,
            )
        self.assertEqual(ctx.exception.error_code, "account_inactive")
        self.assertEqual(ServiceRequest.objects.count(), 0)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class ServiceRequestRoutingTC017Tests(TestCase):
    """TC-017: Atomic SR-YYYY-NNNNN ID generation, SUBMITTED status, job-type routing, and unmapped hold-and-alert VPA (FR-017, DR-020, DR-029, DR-030, DR-068)."""

    def setUp(self) -> None:
        cache.clear()
        self.requester_passcode = "ReqPass#2026!15"
        self.vpa_passcode = "Vpa#2026!TC017Pass20"
        self.assertEqual(len(self.vpa_passcode), 20)

        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(
            name="Engineering Building",
            plumbing_area=PlumbingArea.A,
        )
        self.supervisor = UserAccount.objects.create(
            login_id="SUP-TC017",
            full_name="Engr. Mario Lopez",
            passcode_hash=hash_passcode(self.requester_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.fms_unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            request_form_details="Standard FMS maintenance intake form.",
            supervisor=self.supervisor,
        )
        self.requester = UserAccount.objects.create(
            login_id="FAC-TC017-01",
            full_name="Prof. Rosa Aguilar",
            passcode_hash=hash_passcode(self.requester_passcode),
            role=UserAccount.Role.REQUESTER,
            affiliation="Faculty Member",
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.vpa = UserAccount.objects.create(
            login_id="VPA-TC017",
            full_name="Dr. Ramon Sy",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.requester_login_url = reverse("requester:login")
        self.dashboard_url = reverse("requester:dashboard")
        self.create_url = reverse("requester:request_create")
        self.vpa_login_url = reverse("vpa:login")
        self.vpa_dashboard_url = reverse("vpa:dashboard")
        self.logout_url = reverse("core:logout")

    def tearDown(self) -> None:
        cache.clear()

    def _login_requester(self) -> None:
        resp = self.client.post(
            self.requester_login_url,
            data={"login_id": self.requester.login_id, "passcode": self.requester_passcode},
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(resp.status_code, 302)

    def test_tc017_generates_sequential_id_sets_submitted_and_routes_by_job_type(self) -> None:
        # Direct service call without specifying unit routes automatically by job_type
        sr1 = submit_service_request(
            requester=self.requester,
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Repair wooden door frame in room 202.",
            room_number="EB-202",
            office=self.office,
            building=self.building,
        )
        self.assertEqual(len(sr1.request_number), 13)
        self.assertRegex(sr1.request_number, r"^SR-\d{4}-00001$")
        self.assertEqual(sr1.status, ServiceRequest.Status.SUBMITTED)
        self.assertIsNotNone(sr1.submitted_at)
        self.assertEqual(sr1.unit_id, self.fms_unit.unit_id)

        # HTTP POST routes all remaining JobTypes to FMS and increments sequence
        self._login_requester()
        for seq, job_type in enumerate(
            (
                ServiceRequest.JobType.PLUMBING,
                ServiceRequest.JobType.REPAINTING,
                ServiceRequest.JobType.OFFICE_RENOVATION,
            ),
            start=2,
        ):
            with self.subTest(job_type=job_type, seq=seq):
                resp = self.client.post(
                    self.create_url,
                    data={
                        "unit": str(self.fms_unit.unit_id),
                        "job_type": job_type,
                        "work_category": ServiceRequest.WorkCategory.REPAIR,
                        "other_category_text": "",
                        "details": f"Standardized request details for {job_type} concern.",
                        "room_number": f"EB-10{seq}",
                        "office": str(self.office.office_id),
                        "building": str(self.building.building_id),
                    },
                    secure=True,
                )
                self.assertEqual(resp.status_code, 302)
                latest = ServiceRequest.objects.order_by("-request_id").first()
                assert latest is not None
                self.assertEqual(len(latest.request_number), 13)
                self.assertTrue(latest.request_number.endswith(f"-{seq:05d}"))
                self.assertEqual(latest.status, ServiceRequest.Status.SUBMITTED)
                self.assertEqual(latest.unit_id, self.fms_unit.unit_id)

        # Year rollover starts at 00001 for the new year
        next_year = timezone.now().year + 1
        with patch(
            "requester.services.timezone.now",
            return_value=datetime(next_year, 1, 5, 9, 0, tzinfo=dt_timezone.utc),
        ):
            sr_next_year = submit_service_request(
                requester=self.requester,
                job_type=ServiceRequest.JobType.PLUMBING,
                work_category=ServiceRequest.WorkCategory.INSPECTION,
                details="Inspect water line pressure in new wing.",
                room_number="EB-401",
                office=self.office,
                building=self.building,
            )
        self.assertEqual(sr_next_year.request_number, f"SR-{next_year}-00001")
        self.assertEqual(Notification.objects.count(), 0)

    @override_settings(
        JOB_TYPE_UNIT_MAPPING={
            ServiceRequest.JobType.CARPENTRY: ("Facilities Maintenance and Services",),
        }
    )
    def test_tc017_unmapped_job_type_holds_request_and_alerts_vpa(self) -> None:
        self._login_requester()
        resp = self.client.post(
            self.create_url,
            data={
                "unit": str(self.fms_unit.unit_id),
                "job_type": ServiceRequest.JobType.OFFICE_RENOVATION,
                "work_category": ServiceRequest.WorkCategory.INSTALLATION,
                "other_category_text": "",
                "details": "Install acoustic panels in dean conference room.",
                "room_number": "EB-301",
                "office": str(self.office.office_id),
                "building": str(self.building.building_id),
            },
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], self.dashboard_url)

        held = ServiceRequest.objects.get()
        self.assertRegex(held.request_number, r"^SR-\d{4}-00001$")
        self.assertEqual(held.status, ServiceRequest.Status.SUBMITTED)
        self.assertIsNone(held.unit_id)

        # VPA receives in-app notification alert and audit entry records hold
        notif = Notification.objects.get(user=self.vpa, request=held)
        self.assertIn(held.request_number, notif.message)
        self.assertIn(ServiceRequest.JobType.OFFICE_RENOVATION, notif.message)

        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.STATUS_CHANGE,
                new_value="Held: awaiting VPA routing",
                user=self.requester,
                request=held,
            ).exists()
        )

        # Requester dashboard reflects held state
        req_dash = self.client.get(self.dashboard_url, secure=True)
        self.assertEqual(req_dash.status_code, 200)
        self.assertIn("Held (VPA Alerted)", req_dash.content.decode("utf-8"))

        # VPA logs in and sees the held request without requester PII (NFR-008)
        self.client.post(self.logout_url, secure=True)
        vpa_login = self.client.post(
            self.vpa_login_url,
            data={"passcode": self.vpa_passcode},
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(vpa_login.status_code, 302)

        vpa_dash = self.client.get(self.vpa_dashboard_url, secure=True)
        self.assertEqual(vpa_dash.status_code, 200)
        vpa_body = vpa_dash.content.decode("utf-8")
        self.assertIn(held.request_number, vpa_body)
        self.assertIn(ServiceRequest.JobType.OFFICE_RENOVATION, vpa_body)
        self.assertNotIn(self.requester.full_name, vpa_body)
        self.assertNotIn(self.requester.login_id, vpa_body)

    def test_tc017_missing_registered_unit_in_db_holds_request_and_alerts_vpa(self) -> None:
        # Replace FMS unit assignment by creating only an unrelated unit (after deleting FMS isn't needed;
        # override mapping to point to a non-existent unit name)
        with override_settings(
            JOB_TYPE_UNIT_MAPPING={
                ServiceRequest.JobType.PLUMBING: ("Nonexistent Plumbing Unit",),
            }
        ):
            held = submit_service_request(
                requester=self.requester,
                job_type=ServiceRequest.JobType.PLUMBING,
                work_category=ServiceRequest.WorkCategory.REPAIR,
                details="Pipe burst outside engineering main lobby.",
                room_number="EB-100",
                office=self.office,
                building=self.building,
            )

        self.assertIsNone(held.unit_id)
        self.assertEqual(held.status, ServiceRequest.Status.SUBMITTED)
        self.assertEqual(Notification.objects.filter(user=self.vpa, request=held).count(), 1)

    def test_tc017_integrity_error_retry_generates_unique_request_number(self) -> None:
        real_create = ServiceRequest.objects.create
        attempts = {"count": 0}

        def flaky_create(*args: object, **kwargs: object) -> ServiceRequest:
            attempts["count"] += 1
            if attempts["count"] == 1:
                raise IntegrityError("simulated concurrent request_number collision")
            return real_create(*args, **kwargs)

        with patch("requester.services.ServiceRequest.objects.create", side_effect=flaky_create):
            sr = submit_service_request(
                requester=self.requester,
                job_type=ServiceRequest.JobType.CARPENTRY,
                work_category=ServiceRequest.WorkCategory.REPAIR,
                details="Fix loose wooden handrail on main staircase.",
                room_number="EB-STAIR",
                office=self.office,
                building=self.building,
            )

        self.assertEqual(attempts["count"], 2)
        self.assertRegex(sr.request_number, r"^SR-\d{4}-00001$")
        self.assertEqual(generate_next_request_number(sr.submitted_at.year), f"SR-{sr.submitted_at.year}-00002")


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RequesterPrivacyIsolationTC018Tests(TestCase):
    """TC-018: Requester privacy isolation and anti-IDOR enforcement across list and detail views (FR-018, BR-018, DR-065, NFR-011)."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "ReqPass#2026!15"
        self.vpa_passcode = "Vpa#2026!TC018Pass20"
        passcode_hash = hash_passcode(self.passcode)
        vpa_passcode_hash = hash_passcode(self.vpa_passcode)

        self.office_a = Office.objects.create(name="College of Arts and Sciences")
        self.office_b = Office.objects.create(name="College of Pharmacy")
        self.building = Building.objects.create(
            name="Old Valentine Hall",
            plumbing_area=PlumbingArea.A,
        )
        self.supervisor = UserAccount.objects.create(
            login_id="SUP-TC018",
            full_name="Engr. Mario Lopez",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            request_form_details="Standard FMS maintenance intake form.",
            supervisor=self.supervisor,
        )
        self.requester_a = UserAccount.objects.create(
            login_id="FAC-TC018-A",
            full_name="Prof. Alice Santos",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.REQUESTER,
            affiliation="Faculty Member",
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office_a,
        )
        self.requester_b = UserAccount.objects.create(
            login_id="FAC-TC018-B",
            full_name="Prof. Bruno Mercado",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.REQUESTER,
            affiliation="Department Head",
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office_b,
        )
        self.vpa = UserAccount.objects.create(
            login_id="VPA-TC018",
            full_name="Dr. Ramon Sy",
            passcode_hash=vpa_passcode_hash,
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )

        self.req_a = ServiceRequest.objects.create(
            request_number="SR-2026-00301",
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Alice private office door lock repair details.",
            room_number="OVH-101",
            status=ServiceRequest.Status.SUBMITTED,
            requester=self.requester_a,
            office=self.office_a,
            building=self.building,
            unit=self.unit,
        )
        self.req_b = ServiceRequest.objects.create(
            request_number="SR-2026-00302",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPLACEMENT,
            details="Bruno confidential laboratory sink valve replacement.",
            room_number="OVH-209",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester_b,
            office=self.office_b,
            building=self.building,
            unit=self.unit,
        )

        self.requester_login_url = reverse("requester:login")
        self.core_login_url = reverse("core:login")
        self.logout_url = reverse("core:logout")
        self.dashboard_url = reverse("requester:dashboard")
        self.detail_a_url = reverse(
            "requester:request_detail",
            kwargs={"request_id": self.req_a.request_id},
        )
        self.detail_b_url = reverse(
            "requester:request_detail",
            kwargs={"request_id": self.req_b.request_id},
        )

    def tearDown(self) -> None:
        cache.clear()

    def _login_requester(self, login_id: str) -> None:
        resp = self.client.post(
            self.requester_login_url,
            data={"login_id": login_id, "passcode": self.passcode},
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(resp.status_code, 302)

    def test_tc018_dashboard_shows_only_logged_in_requesters_own_submissions(self) -> None:
        self._login_requester(self.requester_a.login_id)
        resp_a = self.client.get(
            f"{self.dashboard_url}?requester_id={self.requester_b.user_id}&user_id={self.requester_b.user_id}",
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(resp_a.status_code, 200)
        body_a = resp_a.content.decode("utf-8")
        self.assertIn(self.req_a.request_number, body_a)
        self.assertIn(self.detail_a_url, body_a)
        self.assertNotIn(self.req_b.request_number, body_a)
        self.assertNotIn(self.req_b.details, body_a)
        self.assertNotIn(self.detail_b_url, body_a)

        self.client.post(self.logout_url, secure=True)
        self._login_requester(self.requester_b.login_id)
        resp_b = self.client.get(
            f"{self.dashboard_url}?requester_id={self.requester_a.user_id}",
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(resp_b.status_code, 200)
        body_b = resp_b.content.decode("utf-8")
        self.assertIn(self.req_b.request_number, body_b)
        self.assertIn(self.detail_b_url, body_b)
        self.assertNotIn(self.req_a.request_number, body_b)
        self.assertNotIn(self.req_a.details, body_b)
        self.assertNotIn(self.detail_a_url, body_b)

    def test_tc018_requester_can_open_own_request_detail_only(self) -> None:
        self._login_requester(self.requester_a.login_id)
        own_resp = self.client.get(
            self.detail_a_url,
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(own_resp.status_code, 200)
        self.assertIn("no-store", own_resp.get("Cache-Control", ""))
        own_body = own_resp.content.decode("utf-8")
        self.assertIn("IF-003", own_body)
        self.assertIn(self.req_a.request_number, own_body)
        self.assertIn(self.req_a.details, own_body)
        self.assertIn("OVH-101", own_body)

    def test_tc018_cross_requester_idor_access_is_denied_and_audited(self) -> None:
        # Requester A attempts direct URL tampering to Requester B's request
        self._login_requester(self.requester_a.login_id)
        before_a = AuditLogEntry.objects.filter(
            action=AuditLogEntry.Action.DENIED_ACCESS,
            user=self.requester_a,
        ).count()

        idor_a = self.client.get(
            self.detail_b_url,
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(idor_a.status_code, 403)
        self.assertEqual(idor_a.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
        self.assertNotIn(self.req_b.request_number, idor_a.content.decode("utf-8"))
        self.assertNotIn(self.req_b.details, idor_a.content.decode("utf-8"))
        self.assertEqual(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.DENIED_ACCESS,
                user=self.requester_a,
                new_value=self.detail_b_url,
            ).count(),
            before_a + 1,
        )

        # Symmetric check: Requester B attempts to access Requester A's request
        self.client.post(self.logout_url, secure=True)
        self._login_requester(self.requester_b.login_id)
        idor_b = self.client.get(
            self.detail_a_url,
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(idor_b.status_code, 403)
        self.assertEqual(idor_b.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.DENIED_ACCESS,
                user=self.requester_b,
                new_value=self.detail_a_url,
            ).exists()
        )

    def test_tc018_not_found_unauthenticated_and_cross_role_guards_on_detail_route(self) -> None:
        # Unauthenticated redirects to login
        anon = self.client.get(self.detail_a_url, secure=True)
        self.assertEqual(anon.status_code, 302)
        self.assertEqual(anon["Location"], self.core_login_url)

        # Non-Requester (VPA / Unit Staff) receives 403 + DENIED_ACCESS audit log
        for staff in (self.vpa, self.supervisor):
            with self.subTest(role=staff.role):
                self.client.post(self.logout_url, secure=True)
                passcode = self.vpa_passcode if staff is self.vpa else self.passcode
                self.client.post(
                    self.core_login_url,
                    data={"login_id": staff.login_id, "passcode": passcode},
                    secure=True,
                )
                denied = self.client.get(self.detail_a_url, secure=True)
                self.assertEqual(denied.status_code, 403)
                self.assertEqual(denied.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
                self.assertTrue(
                    AuditLogEntry.objects.filter(
                        action=AuditLogEntry.Action.DENIED_ACCESS,
                        user=staff,
                        new_value=self.detail_a_url,
                    ).exists()
                )

        # Missing request_id returns 404 for authenticated requester
        self.client.post(self.logout_url, secure=True)
        self._login_requester(self.requester_a.login_id)
        missing_url = reverse("requester:request_detail", kwargs={"request_id": 999999})
        missing = self.client.get(missing_url, secure=True)
        self.assertEqual(missing.status_code, 404)

    def test_tc018_service_layer_enforces_strict_ownership(self) -> None:
        own = get_requester_service_request(
            self.requester_a,
            request_id=self.req_a.request_id,
        )
        self.assertEqual(own.request_id, self.req_a.request_id)

        with self.assertRaises(ServiceRequestAccessError) as ctx_forbidden:
            get_requester_service_request(
                self.requester_a,
                request_id=self.req_b.request_id,
            )
        self.assertEqual(ctx_forbidden.exception.error_code, "forbidden")
        self.assertEqual(ctx_forbidden.exception.message, ACCESS_DENIED_MESSAGE)

        with self.assertRaises(ServiceRequestAccessError) as ctx_missing:
            get_requester_service_request(
                self.requester_a,
                request_id=999999,
            )
        self.assertEqual(ctx_missing.exception.error_code, "not_found")

        with self.assertRaises(PermissionError):
            get_requester_service_request(
                self.vpa,
                request_id=self.req_a.request_id,
            )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RequesterTaskFinishedNotificationTC019Tests(TestCase):
    """TC-019: Requester in-system notification on Finished task with 3x 1-minute retries and audit fallback (FR-019, IF-010, AS-15, BR-008, DR-056)."""

    def setUp(self) -> None:
        cache.clear()
        self.requester_passcode = "ReqPassTC019#26"
        self.staff_passcode = "UnitStaff#2026!"

        self.office = Office.objects.create(name="College of Pharmacy")
        self.building = Building.objects.create(name="Pharmacy Hall")
        self.supervisor = UserAccount.objects.create(
            login_id="sup_tc019",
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
            supervisor=self.supervisor,
        )
        self.supervisor.unit = self.unit
        self.supervisor.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="FAC-TC019-01",
            full_name="Prof. Elena Ramos",
            passcode_hash=hash_passcode(self.requester_passcode),
            role=UserAccount.Role.REQUESTER,
            affiliation="College of Pharmacy",
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.service_request = ServiceRequest.objects.create(
            request_number="SR-2026-01901",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Repair leaking sink trap in laboratory room 204.",
            room_number="204",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Replaced corroded sink trap and tested drain.",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("1200.00"),
            planned_start=date(2026, 12, 10),
            planned_end=date(2026, 12, 10),
            actual_finish=date(2026, 12, 10),
            status=Task.Status.FINISHED,
            request=self.service_request,
        )

        self.login_url = reverse("core:login")
        self.dashboard_url = reverse("requester:dashboard")

    def tearDown(self) -> None:
        cache.clear()

    def _login_requester(self) -> None:
        resp = self.client.post(
            self.login_url,
            data={"login_id": self.requester.login_id, "passcode": self.requester_passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def test_tc019_finished_task_sends_notification_and_displays_on_requester_dashboard(self) -> None:
        from core.notifications import notify_requester_task_finished

        sleeps: list[float] = []
        result = notify_requester_task_finished(
            task=self.task,
            actor=self.supervisor,
            sleep_fn=sleeps.append,
        )

        self.assertTrue(result.delivered)
        self.assertIsNotNone(result.notification)
        self.assertEqual(result.attempts, 1)
        self.assertEqual(result.retries, 0)
        self.assertIsNone(result.audit_log_entry)
        self.assertEqual(sleeps, [])

        notif = Notification.objects.get(
            user=self.requester,
            request=self.service_request,
        )
        self.assertLessEqual(len(notif.message), 200)
        self.assertIn(self.service_request.request_number, notif.message)
        self.assertIn("Finished", notif.message)
        self.assertIn("Replaced corroded sink trap", notif.message)
        self.assertIn("confirm completion", notif.message.lower())

        # Requester dashboard shows both notification (IF-010) and Finished status (FR-014)
        self._login_requester()
        dash_resp = self.client.get(self.dashboard_url, secure=True)
        self.assertEqual(dash_resp.status_code, 200)
        self.assertContains(dash_resp, notif.message)
        self.assertContains(dash_resp, Task.Status.FINISHED)

    def test_tc019_transient_failure_retries_at_1_minute_intervals_and_succeeds(self) -> None:
        from core.notifications import (
            NOTIFICATION_RETRY_INTERVAL_SECONDS,
            notify_requester_task_finished,
        )

        real_create = Notification.objects.create
        calls = {"count": 0}
        sleeps: list[float] = []

        def flaky_create(*args: object, **kwargs: object) -> Notification:
            calls["count"] += 1
            if calls["count"] <= 2:
                raise DatabaseError("transient notification failure")
            return real_create(*args, **kwargs)

        with patch("core.notifications.Notification.objects.create", side_effect=flaky_create):
            result = notify_requester_task_finished(
                task=self.task,
                actor=self.supervisor,
                sleep_fn=sleeps.append,
            )

        self.assertTrue(result.delivered)
        self.assertEqual(result.attempts, 3)
        self.assertEqual(result.retries, 2)
        self.assertEqual(
            sleeps,
            [NOTIFICATION_RETRY_INTERVAL_SECONDS, NOTIFICATION_RETRY_INTERVAL_SECONDS],
        )
        self.assertIsNone(result.audit_log_entry)
        self.assertEqual(
            Notification.objects.filter(user=self.requester, request=self.service_request).count(),
            1,
        )

    def test_tc019_exhausted_retries_logs_audit_and_keeps_finished_status_in_request_list(self) -> None:
        from core.notifications import (
            NOTIFICATION_MAX_RETRIES,
            NOTIFICATION_RETRY_INTERVAL_SECONDS,
            notify_requester_task_finished,
        )

        sleeps: list[float] = []
        with patch(
            "core.notifications.Notification.objects.create",
            side_effect=DatabaseError("persistent notification outage"),
        ):
            result = notify_requester_task_finished(
                task=self.task,
                actor=self.supervisor,
                sleep_fn=sleeps.append,
            )

        self.assertFalse(result.delivered)
        self.assertIsNone(result.notification)
        self.assertEqual(result.attempts, NOTIFICATION_MAX_RETRIES + 1)
        self.assertEqual(result.retries, NOTIFICATION_MAX_RETRIES)
        self.assertEqual(
            sleeps,
            [NOTIFICATION_RETRY_INTERVAL_SECONDS] * NOTIFICATION_MAX_RETRIES,
        )
        self.assertEqual(Notification.objects.count(), 0)

        # Failure is recorded in AuditLogEntry (FR-019)
        self.assertIsNotNone(result.audit_log_entry)
        audit = AuditLogEntry.objects.get(
            request=self.service_request,
            user=self.supervisor,
        )
        self.assertEqual(audit.old_value, Task.Status.FINISHED)
        self.assertEqual(audit.new_value, Task.Status.FINISHED)
        self.assertIn("Notification delivery failed", audit.reason)
        self.assertIn(self.service_request.request_number, audit.reason)

        # Requester still sees Finished status in their request list (FR-014)
        self.task.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.FINISHED)
        self._login_requester()
        dash_resp = self.client.get(self.dashboard_url, secure=True)
        self.assertEqual(dash_resp.status_code, 200)
        self.assertContains(dash_resp, self.service_request.request_number)
        self.assertContains(dash_resp, Task.Status.FINISHED)

    def test_tc019_long_description_truncates_to_200_chars_and_non_finished_task_rejected(self) -> None:
        from core.notifications import (
            NOTIFICATION_MESSAGE_MAX_LENGTH,
            format_task_finished_notification_message,
            notify_requester_task_finished,
        )

        long_message = format_task_finished_notification_message(
            request_number=self.service_request.request_number,
            task_id=self.task.task_id,
            task_description="X" * 500,
        )
        self.assertLessEqual(len(long_message), NOTIFICATION_MESSAGE_MAX_LENGTH)
        self.assertIn(self.service_request.request_number, long_message)
        self.assertIn("Finished", long_message)
        self.assertIn("confirm completion", long_message.lower())

        self.task.status = Task.Status.IN_PROGRESS
        self.task.save(update_fields=["status"])
        with self.assertRaises(ValueError):
            notify_requester_task_finished(task=self.task, actor=self.supervisor)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RequesterTaskConfirmationTC020Tests(TestCase):
    """TC-020: Requester confirms Finished task with rating (default Fair), optional feedback, confirmedAt, and audit log (FR-020, BR-009, BR-013, DR-032 to DR-034, FR-042)."""

    def setUp(self) -> None:
        cache.clear()
        self.requester_passcode = "ReqPassTC020#26"
        self.other_passcode = "OtherReqTC020#6"
        self.staff_passcode = "UnitStaff#2026!"

        self.office = Office.objects.create(name="College of Law")
        self.building = Building.objects.create(name="New Valentine Hall")
        self.supervisor = UserAccount.objects.create(
            login_id="sup_tc020",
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
            supervisor=self.supervisor,
        )
        self.supervisor.unit = self.unit
        self.supervisor.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="FAC-TC020-01",
            full_name="Prof. Marco Villanueva",
            passcode_hash=hash_passcode(self.requester_passcode),
            role=UserAccount.Role.REQUESTER,
            affiliation="College of Law",
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.other_requester = UserAccount.objects.create(
            login_id="FAC-TC020-02",
            full_name="Prof. Other Requester",
            passcode_hash=hash_passcode(self.other_passcode),
            role=UserAccount.Role.REQUESTER,
            affiliation="College of Law",
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.service_request = ServiceRequest.objects.create(
            request_number="SR-2026-02001",
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Repair classroom door closer in NV-204.",
            room_number="NV-204",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Replaced hydraulic door closer.",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("2400.00"),
            planned_start=date(2026, 12, 10),
            planned_end=date(2026, 12, 10),
            actual_finish=date(2026, 12, 11),
            status=Task.Status.FINISHED,
            request=self.service_request,
        )

        self.login_url = reverse("core:login")
        self.logout_url = reverse("core:logout")
        self.detail_url = reverse(
            "requester:request_detail",
            kwargs={"request_id": self.service_request.request_id},
        )
        self.confirm_url = reverse(
            "requester:task_confirm",
            kwargs={"request_id": self.service_request.request_id},
        )

    def tearDown(self) -> None:
        cache.clear()

    def _login_as(self, login_id: str, passcode: str) -> None:
        resp = self.client.post(
            self.login_url,
            data={"login_id": login_id, "passcode": passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def test_tc020_confirm_finished_task_with_rating_and_feedback(self) -> None:
        self._login_as(self.requester.login_id, self.requester_passcode)

        detail_resp = self.client.get(self.detail_url, secure=True)
        self.assertEqual(detail_resp.status_code, 200)
        self.assertContains(detail_resp, self.confirm_url)

        feedback_text = "Work was completed neatly and door closes smoothly."
        resp = self.client.post(
            self.confirm_url,
            data={
                "satisfaction_rating": Task.SatisfactionRating.EXCELLENT,
                "feedback": feedback_text,
            },
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], self.detail_url)

        self.task.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.CONFIRMED)
        self.assertEqual(self.task.satisfaction_rating, Task.SatisfactionRating.EXCELLENT)
        self.assertEqual(self.task.feedback, feedback_text)
        self.assertIsNotNone(self.task.confirmed_at)
        assert self.task.confirmed_at is not None
        assert self.task.actual_finish is not None
        self.assertGreaterEqual(self.task.confirmed_at, self.task.actual_finish)

        audit = AuditLogEntry.objects.get(
            action=AuditLogEntry.Action.STATUS_CHANGE,
            request=self.service_request,
            user=self.requester,
        )
        self.assertEqual(audit.old_value, Task.Status.FINISHED)
        self.assertEqual(audit.new_value, Task.Status.CONFIRMED)
        self.assertIn("Excellent", audit.reason)

        # Confirmed detail page shows recorded rating/feedback and hides confirmation form
        after_resp = self.client.get(self.detail_url, secure=True)
        self.assertEqual(after_resp.status_code, 200)
        self.assertContains(after_resp, Task.SatisfactionRating.EXCELLENT)
        self.assertContains(after_resp, feedback_text)
        self.assertNotContains(after_resp, self.confirm_url)

    def test_tc020_confirm_without_rating_defaults_to_fair(self) -> None:
        self._login_as(self.requester.login_id, self.requester_passcode)

        resp = self.client.post(
            self.confirm_url,
            data={"satisfaction_rating": "", "feedback": ""},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

        self.task.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.CONFIRMED)
        self.assertEqual(self.task.satisfaction_rating, Task.SatisfactionRating.FAIR)
        self.assertEqual(self.task.feedback, "")
        self.assertIsNotNone(self.task.confirmed_at)

        audit = AuditLogEntry.objects.get(
            action=AuditLogEntry.Action.STATUS_CHANGE,
            request=self.service_request,
            user=self.requester,
        )
        self.assertEqual(audit.old_value, Task.Status.FINISHED)
        self.assertEqual(audit.new_value, Task.Status.CONFIRMED)
        self.assertIn("Fair", audit.reason)

    def test_tc020_validation_boundaries_and_db_rollback(self) -> None:
        from requester.services import (
            CONFIRMATION_NOT_SAVED_MESSAGE,
            FEEDBACK_TOO_LONG_MESSAGE,
            INVALID_SATISFACTION_RATING_MESSAGE,
            TASK_FEEDBACK_MAX_LENGTH,
        )

        self._login_as(self.requester.login_id, self.requester_passcode)

        # Invalid rating choice -> 400, task stays Finished
        bad_rating = self.client.post(
            self.confirm_url,
            data={"satisfaction_rating": "Superb", "feedback": "Nice"},
            secure=True,
        )
        self.assertEqual(bad_rating.status_code, 400)
        self.assertIn(INVALID_SATISFACTION_RATING_MESSAGE, bad_rating.content.decode("utf-8"))
        self.task.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.FINISHED)

        # Feedback > 500 characters -> 400, task stays Finished
        too_long = "F" * (TASK_FEEDBACK_MAX_LENGTH + 1)
        bad_fb = self.client.post(
            self.confirm_url,
            data={"satisfaction_rating": Task.SatisfactionRating.GOOD, "feedback": too_long},
            secure=True,
        )
        self.assertEqual(bad_fb.status_code, 400)
        self.assertIn(FEEDBACK_TOO_LONG_MESSAGE, bad_fb.content.decode("utf-8"))
        self.task.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.FINISHED)

        # DB failure during audit log write rolls back atomically
        with patch(
            "requester.services.AuditLogEntry.objects.create",
            side_effect=DatabaseError("simulated audit failure"),
        ):
            fail_resp = self.client.post(
                self.confirm_url,
                data={"satisfaction_rating": Task.SatisfactionRating.GOOD, "feedback": "Great"},
                secure=True,
            )
        self.assertEqual(fail_resp.status_code, 500)
        self.assertIn(CONFIRMATION_NOT_SAVED_MESSAGE, fail_resp.content.decode("utf-8"))
        self.task.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.FINISHED)
        self.assertEqual(self.task.satisfaction_rating, "")
        self.assertIsNone(self.task.confirmed_at)

        # Exact 500-character feedback succeeds
        exact_500 = "F" * TASK_FEEDBACK_MAX_LENGTH
        ok_resp = self.client.post(
            self.confirm_url,
            data={"satisfaction_rating": Task.SatisfactionRating.SATISFACTORY, "feedback": exact_500},
            secure=True,
        )
        self.assertEqual(ok_resp.status_code, 302)
        self.task.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.CONFIRMED)
        self.assertEqual(self.task.feedback, exact_500)

    def test_tc020_br009_state_guard_idor_and_role_guards(self) -> None:
        # Unauthenticated redirects to login
        anon = self.client.post(self.confirm_url, secure=True)
        self.assertEqual(anon.status_code, 302)
        self.assertEqual(anon["Location"], self.login_url)

        # Another requester cannot confirm someone else's task (BR-018, FR-018)
        self._login_as(self.other_requester.login_id, self.other_passcode)
        idor = self.client.post(
            self.confirm_url,
            data={"satisfaction_rating": Task.SatisfactionRating.GOOD},
            secure=True,
        )
        self.assertEqual(idor.status_code, 403)
        self.assertEqual(idor.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
        self.task.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.FINISHED)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.DENIED_ACCESS,
                user=self.other_requester,
            ).exists()
        )

        # Non-requester role receives 403
        self.client.post(self.logout_url, secure=True)
        self._login_as(self.supervisor.login_id, self.staff_passcode)
        non_req = self.client.post(self.confirm_url, secure=True)
        self.assertEqual(non_req.status_code, 403)

        # Owner checks: GET -> 405, missing -> 404, non-Finished -> 409 (BR-009)
        self.client.post(self.logout_url, secure=True)
        self._login_as(self.requester.login_id, self.requester_passcode)
        self.assertEqual(self.client.get(self.confirm_url, secure=True).status_code, 405)

        missing_url = reverse("requester:task_confirm", kwargs={"request_id": 999999})
        self.assertEqual(self.client.post(missing_url, secure=True).status_code, 404)

        for non_finished in (
            Task.Status.PENDING,
            Task.Status.AWAITING_APPROVAL,
            Task.Status.IN_PROGRESS,
            Task.Status.DISCARDED,
            Task.Status.CONFIRMED,
        ):
            with self.subTest(status=non_finished):
                self.task.status = non_finished
                self.task.save(update_fields=["status"])
                resp = self.client.post(
                    self.confirm_url,
                    data={"satisfaction_rating": Task.SatisfactionRating.GOOD},
                    secure=True,
                )
                self.assertEqual(resp.status_code, 409)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RequesterTaskDenialTC021Tests(TestCase):
    """TC-021: Requester denies Finished task with mandatory reason, resets to Pending, audits, and notifies unit supervisor (FR-021, UC-06, UC-17, DR-087, FR-042, IF-010)."""

    def setUp(self) -> None:
        cache.clear()
        self.requester_passcode = "ReqPassTC021#26"
        self.other_passcode = "OtherReqTC021#6"
        self.staff_passcode = "UnitStaff#2026!"

        self.office = Office.objects.create(name="College of Business")
        self.building = Building.objects.create(name="Lopez Memorial Hall")
        self.supervisor = UserAccount.objects.create(
            login_id="sup_tc021",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.secretary = UserAccount.objects.create(
            login_id="sec_tc021",
            full_name="Liza Villanueva",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS maintenance form.",
            supervisor=self.supervisor,
            secretary=self.secretary,
        )
        self.supervisor.unit = self.unit
        self.supervisor.save(update_fields=["unit"])
        self.secretary.unit = self.unit
        self.secretary.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="FAC-TC021-01",
            full_name="Prof. Sofia Cruz",
            passcode_hash=hash_passcode(self.requester_passcode),
            role=UserAccount.Role.REQUESTER,
            affiliation="College of Business",
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.other_requester = UserAccount.objects.create(
            login_id="FAC-TC021-02",
            full_name="Prof. Other Requester",
            passcode_hash=hash_passcode(self.other_passcode),
            role=UserAccount.Role.REQUESTER,
            affiliation="College of Business",
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.service_request = ServiceRequest.objects.create(
            request_number="SR-2026-02101",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Fix leaking water supply valve in faculty restroom.",
            room_number="LH-108",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Replaced shutoff valve gasket.",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("900.00"),
            planned_start=date(2026, 12, 10),
            planned_end=date(2026, 12, 10),
            actual_finish=date(2026, 12, 11),
            status=Task.Status.FINISHED,
            request=self.service_request,
        )

        self.login_url = reverse("core:login")
        self.logout_url = reverse("core:logout")
        self.detail_url = reverse(
            "requester:request_detail",
            kwargs={"request_id": self.service_request.request_id},
        )
        self.deny_url = reverse(
            "requester:task_deny",
            kwargs={"request_id": self.service_request.request_id},
        )
        self.unit_dashboard_url = reverse("unit:dashboard")

    def tearDown(self) -> None:
        cache.clear()

    def _login_as(self, login_id: str, passcode: str) -> None:
        resp = self.client.post(
            self.login_url,
            data={"login_id": login_id, "passcode": passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def test_tc021_deny_finished_task_records_reason_resets_pending_audits_and_notifies_supervisor(self) -> None:
        self._login_as(self.requester.login_id, self.requester_passcode)

        detail_resp = self.client.get(self.detail_url, secure=True)
        self.assertEqual(detail_resp.status_code, 200)
        self.assertContains(detail_resp, self.deny_url)

        reason = "Valve is still dripping continuously under normal water pressure."
        resp = self.client.post(
            self.deny_url,
            data={"denial_reason": reason},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], self.detail_url)

        self.task.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.PENDING)
        self.assertEqual(self.task.denial_reason, reason)

        audit = AuditLogEntry.objects.get(
            action=AuditLogEntry.Action.STATUS_CHANGE,
            request=self.service_request,
            user=self.requester,
        )
        self.assertEqual(audit.old_value, Task.Status.FINISHED)
        self.assertEqual(audit.new_value, Task.Status.PENDING)
        self.assertEqual(audit.reason, reason)

        # Concerned unit supervisor is notified (IF-010, FR-021)
        notif = Notification.objects.get(
            user=self.supervisor,
            request=self.service_request,
        )
        self.assertLessEqual(len(notif.message), 200)
        self.assertIn(self.service_request.request_number, notif.message)
        self.assertIn("Pending", notif.message)
        self.assertIn(reason, notif.message)

        # Supervisor sees the notification on IF-002 unit dashboard
        self.client.post(self.logout_url, secure=True)
        self._login_as(self.supervisor.login_id, self.staff_passcode)
        unit_resp = self.client.get(self.unit_dashboard_url, secure=True)
        self.assertEqual(unit_resp.status_code, 200)
        self.assertContains(unit_resp, notif.message)

    def test_tc021_empty_whitespace_and_overlong_reason_keep_task_finished(self) -> None:
        from requester.services import (
            DENIAL_REASON_REQUIRED_MESSAGE,
            DENIAL_REASON_TOO_LONG_MESSAGE,
            TASK_DENIAL_REASON_MAX_LENGTH,
        )

        self._login_as(self.requester.login_id, self.requester_passcode)

        for empty_reason in ("", "   ", "\t\n"):
            with self.subTest(empty_reason=repr(empty_reason)):
                resp = self.client.post(
                    self.deny_url,
                    data={"denial_reason": empty_reason},
                    secure=True,
                )
                self.assertEqual(resp.status_code, 400)
                self.assertIn(DENIAL_REASON_REQUIRED_MESSAGE, resp.content.decode("utf-8"))

                self.task.refresh_from_db()
                self.assertEqual(self.task.status, Task.Status.FINISHED)
                self.assertEqual(self.task.denial_reason, "")
                self.assertEqual(AuditLogEntry.objects.count(), 0)
                self.assertEqual(Notification.objects.count(), 0)

        # Over 500 characters rejected
        too_long = "R" * (TASK_DENIAL_REASON_MAX_LENGTH + 1)
        resp_long = self.client.post(
            self.deny_url,
            data={"denial_reason": too_long},
            secure=True,
        )
        self.assertEqual(resp_long.status_code, 400)
        self.assertIn(DENIAL_REASON_TOO_LONG_MESSAGE, resp_long.content.decode("utf-8"))
        self.task.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.FINISHED)

        # Exact 500-char reason succeeds and safely truncates audit reason (300) and notification (<=200)
        exact_500 = "R" * TASK_DENIAL_REASON_MAX_LENGTH
        ok_resp = self.client.post(
            self.deny_url,
            data={"denial_reason": exact_500},
            secure=True,
        )
        self.assertEqual(ok_resp.status_code, 302)
        self.task.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.PENDING)
        self.assertEqual(self.task.denial_reason, exact_500)

        audit = AuditLogEntry.objects.get(
            action=AuditLogEntry.Action.STATUS_CHANGE,
            request=self.service_request,
        )
        self.assertEqual(len(audit.reason), 300)
        self.assertEqual(audit.reason, exact_500[:300])

        notif = Notification.objects.get(user=self.supervisor, request=self.service_request)
        self.assertLessEqual(len(notif.message), 200)
        self.assertIn(self.service_request.request_number, notif.message)
        self.assertIn("Pending", notif.message)

    def test_tc021_db_failure_rolls_back_atomically(self) -> None:
        from requester.services import DENIAL_NOT_SAVED_MESSAGE

        self._login_as(self.requester.login_id, self.requester_passcode)
        for target in (
            "requester.services.AuditLogEntry.objects.create",
            "requester.services.Notification.objects.create",
        ):
            with self.subTest(target=target):
                with patch(target, side_effect=DatabaseError("simulated DB failure")):
                    resp = self.client.post(
                        self.deny_url,
                        data={"denial_reason": "Still leaking."},
                        secure=True,
                    )
                self.assertEqual(resp.status_code, 500)
                self.assertIn(DENIAL_NOT_SAVED_MESSAGE, resp.content.decode("utf-8"))
                self.task.refresh_from_db()
                self.assertEqual(self.task.status, Task.Status.FINISHED)
                self.assertEqual(self.task.denial_reason, "")

    def test_tc021_state_idor_and_role_guards(self) -> None:
        anon = self.client.post(self.deny_url, data={"denial_reason": "Reason"}, secure=True)
        self.assertEqual(anon.status_code, 302)
        self.assertEqual(anon["Location"], self.login_url)

        self._login_as(self.other_requester.login_id, self.other_passcode)
        idor = self.client.post(self.deny_url, data={"denial_reason": "Unauthorized"}, secure=True)
        self.assertEqual(idor.status_code, 403)
        self.assertEqual(idor.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
        self.task.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.FINISHED)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.DENIED_ACCESS,
                user=self.other_requester,
            ).exists()
        )

        self.client.post(self.logout_url, secure=True)
        self._login_as(self.supervisor.login_id, self.staff_passcode)
        self.assertEqual(
            self.client.post(self.deny_url, data={"denial_reason": "Wrong role"}, secure=True).status_code,
            403,
        )

        self.client.post(self.logout_url, secure=True)
        self._login_as(self.requester.login_id, self.requester_passcode)
        self.assertEqual(self.client.get(self.deny_url, secure=True).status_code, 405)

        missing_url = reverse("requester:task_deny", kwargs={"request_id": 999999})
        self.assertEqual(
            self.client.post(missing_url, data={"denial_reason": "Missing"}, secure=True).status_code,
            404,
        )

        for non_finished in (
            Task.Status.PENDING,
            Task.Status.AWAITING_APPROVAL,
            Task.Status.IN_PROGRESS,
            Task.Status.CONFIRMED,
            Task.Status.DISCARDED,
        ):
            with self.subTest(status=non_finished):
                self.task.status = non_finished
                self.task.save(update_fields=["status"])
                resp = self.client.post(
                    self.deny_url,
                    data={"denial_reason": "Invalid state"},
                    secure=True,
                )
                self.assertEqual(resp.status_code, 409)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class Phase3RequesterHTMXPortalTests(TestCase):
    """Phase 3: Verify Requester Portal HTMX partial swaps, filtering, Alpine helpers, and OOB toasts."""

    def setUp(self) -> None:
        cache.clear()
        self.req_passcode = "Requester#2026!"
        self.staff_passcode = "UnitStaff#2026!"
        self.office = Office.objects.create(name="College of Education")
        self.building = Building.objects.create(name="Weston Hall")
        self.supervisor = UserAccount.objects.create(
            login_id="sup_p3",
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
            supervisor=self.supervisor,
        )
        self.supervisor.unit = self.unit
        self.supervisor.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="req_p3",
            full_name="Prof. Sofia Cruz",
            passcode_hash=hash_passcode(self.req_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.req_submitted = ServiceRequest.objects.create(
            request_number="SR-2026-03001",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Repair leaking valve in lab sink.",
            room_number="101",
            status=ServiceRequest.Status.SUBMITTED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.req_processed = ServiceRequest.objects.create(
            request_number="SR-2026-03002",
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Fix cabinet latch in faculty room.",
            room_number="202",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.finished_task = Task.objects.create(
            description="Fix cabinet latch",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("500.00"),
            planned_start=date(2026, 12, 14),
            planned_end=date(2026, 12, 15),
            status=Task.Status.FINISHED,
            request=self.req_processed,
        )
        login_resp = self.client.post(
            reverse("requester:login"),
            data={"login_id": self.requester.login_id, "passcode": self.req_passcode},
            secure=True,
        )
        self.assertEqual(login_resp.status_code, 302)

    def tearDown(self) -> None:
        cache.clear()

    def test_htmx_dashboard_status_filter_and_pagination(self) -> None:
        dash_url = reverse("requester:dashboard")
        resp = self.client.get(
            f"{dash_url}?status=Submitted",
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("HX-Request", resp.get("Vary", ""))
        body = resp.content.decode("utf-8")
        self.assertIn('id="requests-list-region"', body)
        self.assertIn("SR-2026-03001", body)
        self.assertNotIn("SR-2026-03002", body)
        self.assertNotIn("<!DOCTYPE html>", body)

        page_resp = self.client.get(
            f"{dash_url}?page=2&page_size=1",
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(page_resp.status_code, 200)
        page_body = page_resp.content.decode("utf-8")
        self.assertIn("Page 2 of 2 (2 total)", page_body)
        self.assertNotIn("<!DOCTYPE html>", page_body)

    def test_request_create_renders_alpine_helpers(self) -> None:
        resp = self.client.get(reverse("requester:request_create"), secure=True)
        self.assertEqual(resp.status_code, 200)
        body = resp.content.decode("utf-8")
        self.assertIn('id="job-type-routes"', body)
        self.assertIn("x-data=", body)
        self.assertIn("x-collapse", body)
        self.assertIn("What happens next", body)
        self.assertIn("At least 10 characters.", body)

    def test_htmx_task_deny_validation_and_confirm_oob_toast(self) -> None:
        deny_url = reverse("requester:task_deny", kwargs={"request_id": self.req_processed.request_id})
        bad_deny = self.client.post(
            deny_url,
            data={"denial_reason": ""},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(bad_deny.status_code, 400)
        bad_body = bad_deny.content.decode("utf-8")
        self.assertIn('id="request-detail-region"', bad_body)
        self.assertIn('role="alert"', bad_body)
        self.assertNotIn("<!DOCTYPE html>", bad_body)

        ok_deny = self.client.post(
            deny_url,
            data={"denial_reason": "Door still sticks when closing."},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(ok_deny.status_code, 200)
        ok_deny_body = ok_deny.content.decode("utf-8")
        self.assertIn('hx-swap-oob="beforeend"', ok_deny_body)
        self.assertIn("Pending", ok_deny_body)
        self.assertNotIn('id="confirm-completion"', ok_deny_body)

        # Reset to Finished and test HTMX confirmation
        self.finished_task.status = Task.Status.FINISHED
        self.finished_task.save(update_fields=["status"])
        confirm_url = reverse("requester:task_confirm", kwargs={"request_id": self.req_processed.request_id})
        ok_confirm = self.client.post(
            confirm_url,
            data={"satisfaction_rating": Task.SatisfactionRating.EXCELLENT, "feedback": "Great job!"},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(ok_confirm.status_code, 200)
        confirm_body = ok_confirm.content.decode("utf-8")
        self.assertIn('id="request-detail-region"', confirm_body)
        self.assertIn('hx-swap-oob="beforeend"', confirm_body)
        self.assertIn("Confirmed", confirm_body)
        self.assertIn("Excellent", confirm_body)
        self.assertNotIn('id="confirm-completion"', confirm_body)


