"""Unit tests for the Requester user-class application (IF-002 / IF-003, TC-011, TC-012)."""

from unittest.mock import patch

from django.core.cache import cache
from django.db import DatabaseError, IntegrityError
from django.test import TestCase, override_settings
from django.urls import reverse

from core.approvals import list_pending_requester_registrations
from core.auth import (
    ACCESS_DENIED_MESSAGE,
    SESSION_USER_ID_KEY,
    authenticate_user,
    hash_passcode,
    verify_passcode,
)
from core.models import AuditLogEntry, Office, UserAccount
from requester.services import (
    AFFILIATION_REQUIRED_MESSAGE,
    AFFILIATION_TOO_LONG_MESSAGE,
    DUPLICATE_FACULTY_ID_MESSAGE,
    FACULTY_ID_REQUIRED_MESSAGE,
    FACULTY_ID_TOO_LONG_MESSAGE,
    FULL_NAME_INVALID_MESSAGE,
    FULL_NAME_REQUIRED_MESSAGE,
    FULL_NAME_TOO_LONG_MESSAGE,
    OFFICE_REQUIRED_MESSAGE,
    PASSCODE_LENGTH_MESSAGE,
    REGISTRATION_NOT_SUBMITTED_MESSAGE,
    STUDENT_EXCLUDED_MESSAGE,
    RequesterRegistrationError,
    get_requester_office,
    register_requester,
    submit_pending_registration_for_vpa_approval,
)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RequesterApplicationTests(TestCase):
    """Verify Requester routes, role isolation, and office-scoping services."""

    def setUp(self) -> None:
        self.passcode = "ReqPass#2026"
        passcode_hash = hash_passcode(self.passcode)

        self.office = Office.objects.create(name="College of Arts and Sciences")
        self.requester = UserAccount.objects.create(
            login_id="req_app_01",
            full_name="Grace Bautista",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.vpa = UserAccount.objects.create(
            login_id="vpa_req_test",
            full_name="Dr. Ramon Sy",
            passcode_hash=passcode_hash,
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
            data={"login_id": self.requester.login_id, "passcode": self.passcode},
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
            data={"login_id": self.vpa.login_id, "passcode": self.passcode},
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

