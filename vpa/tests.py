"""Unit tests for the VPA user-class application (IF-001, TC-002, TC-004)."""

from datetime import date, timedelta
from decimal import Decimal
from unittest.mock import patch

from django.core.cache import cache
from django.db import DatabaseError
from django.http import HttpResponse
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from core.auth import ACCESS_DENIED_MESSAGE, hash_passcode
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
from vpa.services import (
    APPROVAL_NOT_SAVED_MESSAGE,
    INVALID_VALUES_MESSAGE,
    REJECTION_NOT_SAVED_MESSAGE,
    REJECTION_REASON_MAX_LENGTH,
    REJECTION_REASON_REQUIRED_MESSAGE,
    REJECTION_REASON_TOO_LONG_MESSAGE,
    UNIT_ALREADY_EXISTS_MESSAGE,
    UNIT_BUDGET_DEFAULT,
    VPA_COOLDOWN_SECONDS,
    VPA_PASSCODE_LENGTH,
    DECLINE_NOT_SAVED_MESSAGE,
    DECLINE_REASON_MAX_LENGTH,
    DECLINE_REASON_REQUIRED_MESSAGE,
    DECLINE_REASON_TOO_LONG_MESSAGE,
)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class VPALoginPasscodeTC002Tests(TestCase):
    """TC-002: VPA 20-character passcode validation, hash verification, and 5-second cooldown."""

    def setUp(self) -> None:
        cache.clear()
        self.valid_passcode = "Vpa#2026!SecurePassX"  # Exactly 20 characters
        self.assertEqual(len(self.valid_passcode), VPA_PASSCODE_LENGTH)

        self.vpa = UserAccount.objects.create(
            login_id="vpa_tc002",
            full_name="Dr. Elena Mendoza",
            passcode_hash=hash_passcode(self.valid_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.requester = UserAccount.objects.create(
            login_id="req_tc002",
            full_name="Carlos Navarro",
            passcode_hash=hash_passcode("ReqPass#2026!15"),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.vpa_login_url = reverse("vpa:login")
        self.vpa_dashboard_url = reverse("vpa:dashboard")
        self.login_url = reverse("core:login")
        self.logout_url = reverse("core:logout")

    def tearDown(self) -> None:
        cache.clear()

    def _submit_vpa_passcode(
        self, passcode: str, login_id: str | None = None
    ) -> HttpResponse:
        payload: dict[str, str] = {"passcode": passcode}
        if login_id is not None:
            payload["login_id"] = login_id
        return self.client.post(
            self.vpa_login_url,
            data=payload,
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )

    def test_tc002_valid_20_char_passcode_authenticates_and_opens_if001(self) -> None:
        self.assertEqual(self.vpa_login_url, "/vpa/login/")
        self.assertEqual(self.vpa_dashboard_url, "/vpa/")

        get_resp = self.client.get(self.vpa_login_url, secure=True)
        self.assertEqual(get_resp.status_code, 200)

        login_resp = self._submit_vpa_passcode(self.valid_passcode)
        self.assertEqual(login_resp.status_code, 302)
        self.assertEqual(login_resp["Location"], self.vpa_dashboard_url)

        dashboard_resp = self.client.get(
            self.vpa_dashboard_url,
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(dashboard_resp.status_code, 200)
        body = dashboard_resp.content.decode("utf-8")
        self.assertIn("IF-001", body)
        self.assertNotIn("IF-002", body)
        self.assertNotIn("IF-003", body)

        revisit_resp = self.client.get(self.vpa_login_url, secure=True)
        self.assertEqual(revisit_resp.status_code, 302)
        self.assertEqual(revisit_resp["Location"], self.vpa_dashboard_url)

    def test_tc002_wrong_length_passcodes_deny_and_enforce_5s_cooldown(self) -> None:
        wrong_lengths = [
            "",
            "short_19_characters",
            "too_long_21_character",
        ]
        for bad_passcode in wrong_lengths:
            with self.subTest(length=len(bad_passcode)):
                self.client.post(self.logout_url, secure=True)
                cache.clear()
                t0 = timezone.now()
                with patch("vpa.services.timezone.now", return_value=t0):
                    resp = self._submit_vpa_passcode(bad_passcode)
                    self.assertEqual(resp.status_code, 401)
                    self.assertEqual(
                        resp.headers.get("Retry-After"), str(VPA_COOLDOWN_SECONDS)
                    )

                    blocked = self._submit_vpa_passcode(self.valid_passcode)
                    self.assertEqual(blocked.status_code, 429)
                    self.assertEqual(
                        blocked.headers.get("Retry-After"), str(VPA_COOLDOWN_SECONDS)
                    )

                with patch(
                    "vpa.services.timezone.now",
                    return_value=t0 + timedelta(seconds=VPA_COOLDOWN_SECONDS),
                ):
                    allowed = self._submit_vpa_passcode(self.valid_passcode)
                    self.assertEqual(allowed.status_code, 302)
                    self.assertEqual(allowed["Location"], self.vpa_dashboard_url)

    def test_tc002_mismatched_20_char_passcode_denies_audits_and_enforces_5s_cooldown(
        self,
    ) -> None:
        wrong_20_char = "Wrong20CharPass#9999"
        self.assertEqual(len(wrong_20_char), VPA_PASSCODE_LENGTH)

        t0 = timezone.now()
        before_audit = AuditLogEntry.objects.filter(
            action=AuditLogEntry.Action.DENIED_ACCESS,
            user=self.vpa,
        ).count()

        with patch("vpa.services.timezone.now", return_value=t0):
            resp = self._submit_vpa_passcode(wrong_20_char)
            self.assertEqual(resp.status_code, 401)
            self.assertEqual(resp.headers.get("Retry-After"), str(VPA_COOLDOWN_SECONDS))

        self.assertEqual(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.DENIED_ACCESS,
                user=self.vpa,
            ).count(),
            before_audit + 1,
        )

        with patch("vpa.services.timezone.now", return_value=t0 + timedelta(seconds=4)):
            still_blocked = self._submit_vpa_passcode(self.valid_passcode)
            self.assertEqual(still_blocked.status_code, 429)
            self.assertEqual(still_blocked.headers.get("Retry-After"), "1")

        with patch("vpa.services.timezone.now", return_value=t0 + timedelta(seconds=5)):
            success = self._submit_vpa_passcode(self.valid_passcode)
            self.assertEqual(success.status_code, 302)
            self.assertEqual(success["Location"], self.vpa_dashboard_url)

    def test_tc002_inactive_vpa_and_cross_role_access_to_vpa_login(self) -> None:
        self.client.post(
            self.login_url,
            data={"login_id": self.requester.login_id, "passcode": "ReqPass#2026!15"},
            secure=True,
        )
        cross_resp = self.client.get(self.vpa_login_url, secure=True)
        self.assertEqual(cross_resp.status_code, 403)
        self.assertEqual(cross_resp.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)

        self.client.post(self.logout_url, secure=True)
        self.vpa.is_active = False
        self.vpa.save(update_fields=["is_active"])
        denied = self._submit_vpa_passcode(self.valid_passcode)
        self.assertEqual(denied.status_code, 401)
        self.assertEqual(denied.headers.get("Retry-After"), str(VPA_COOLDOWN_SECONDS))


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class VPAUnitRegistrationTC004Tests(TestCase):
    """TC-004: VPA service unit registration (FR-004, DR-001–DR-003, DR-078–DR-080, BR-01)."""

    def setUp(self) -> None:
        cache.clear()
        self.vpa_passcode = "Vpa#2026!UnitReg0004"
        self.staff_passcode = "UnitStaff#2026!"

        self.vpa = UserAccount.objects.create(
            login_id="vpa_tc004",
            full_name="Dr. Elena Mendoza",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.supervisor = UserAccount.objects.create(
            login_id="sup_tc004",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.secretary = UserAccount.objects.create(
            login_id="sec_tc004",
            full_name="Liza Villanueva",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.requester = UserAccount.objects.create(
            login_id="req_tc004",
            full_name="Prof. Mario Santos",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )

        self.vpa_login_url = reverse("vpa:login")
        self.vpa_dashboard_url = reverse("vpa:dashboard")
        self.unit_register_url = reverse("vpa:unit_register")
        self.login_url = reverse("core:login")
        self.logout_url = reverse("core:logout")

    def tearDown(self) -> None:
        cache.clear()

    def _login_as_vpa(self) -> None:
        resp = self.client.post(
            self.vpa_login_url,
            data={"passcode": self.vpa_passcode},
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(resp.status_code, 302)

    def test_tc004_vpa_registers_unit_with_all_fields_and_optional_secretary(
        self,
    ) -> None:
        self._login_as_vpa()

        get_resp = self.client.get(self.unit_register_url, secure=True)
        self.assertEqual(get_resp.status_code, 200)
        self.assertContains(get_resp, "Register Service Unit")
        self.assertContains(get_resp, f"{UNIT_BUDGET_DEFAULT:.2f}")

        # Register unit with supervisor, secretary, and custom budget limit
        post_resp = self.client.post(
            self.unit_register_url,
            data={
                "name": "Facilities Maintenance and Services",
                "supervisor": str(self.supervisor.user_id),
                "secretary": str(self.secretary.user_id),
                "budget_limit": "250000.50",
                "request_form_details": "Carpentry, plumbing, repainting, and office renovation.",
            },
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(post_resp.status_code, 302)
        self.assertEqual(post_resp["Location"], self.vpa_dashboard_url)

        unit = Unit.objects.get(name="Facilities Maintenance and Services")
        self.assertEqual(unit.supervisor_id, self.supervisor.user_id)
        self.assertEqual(unit.secretary_id, self.secretary.user_id)
        self.assertEqual(unit.budget_limit, Decimal("250000.50"))
        self.assertEqual(
            unit.request_form_details,
            "Carpentry, plumbing, repainting, and office renovation.",
        )

        # Dashboard renders newly registered unit
        dash_resp = self.client.get(self.vpa_dashboard_url, secure=True)
        self.assertEqual(dash_resp.status_code, 200)
        self.assertContains(dash_resp, "Facilities Maintenance and Services")
        self.assertContains(dash_resp, "250,000.50")

        # Register second unit without optional secretary and with default budget (omitted)
        post_resp_2 = self.client.post(
            self.unit_register_url,
            data={
                "name": "Campus Security Unit",
                "supervisor": str(self.supervisor.user_id),
                "secretary": "",
                "budget_limit": "",
                "request_form_details": "Campus safety, gate monitoring, and patrol requests.",
            },
            secure=True,
        )
        self.assertEqual(post_resp_2.status_code, 302)
        unit2 = Unit.objects.get(name="Campus Security Unit")
        self.assertIsNone(unit2.secretary)
        self.assertEqual(unit2.budget_limit, UNIT_BUDGET_DEFAULT)

        # Boundary budget values: 0.00 and 10,000,000.00
        for idx, boundary_budget in enumerate(("0.00", "10000000.00"), start=1):
            resp = self.client.post(
                self.unit_register_url,
                data={
                    "name": f"Boundary Unit {idx}",
                    "supervisor": str(self.supervisor.user_id),
                    "secretary": "",
                    "budget_limit": boundary_budget,
                    "request_form_details": "Boundary test details.",
                },
                secure=True,
            )
            self.assertEqual(resp.status_code, 302)
            self.assertEqual(
                Unit.objects.get(name=f"Boundary Unit {idx}").budget_limit,
                Decimal(boundary_budget),
            )

    def test_tc004_duplicate_unit_name_returns_unit_already_exists(self) -> None:
        self._login_as_vpa()
        Unit.objects.create(
            name="Facilities Maintenance and Services",
            supervisor=self.supervisor,
            budget_limit=Decimal("100000.00"),
            request_form_details="Existing unit details.",
        )

        for duplicate_name in (
            "Facilities Maintenance and Services",
            "facilities maintenance and services",
        ):
            with self.subTest(duplicate_name=duplicate_name):
                resp = self.client.post(
                    self.unit_register_url,
                    data={
                        "name": duplicate_name,
                        "supervisor": str(self.supervisor.user_id),
                        "secretary": str(self.secretary.user_id),
                        "budget_limit": "150000.00",
                        "request_form_details": "Preserved form details.",
                    },
                    secure=True,
                )
                self.assertEqual(resp.status_code, 409)
                body = resp.content.decode("utf-8")
                self.assertIn(UNIT_ALREADY_EXISTS_MESSAGE, body)
                self.assertIn("Preserved form details.", body)
                self.assertEqual(Unit.objects.count(), 1)

    def test_tc004_negative_or_invalid_budget_and_fields_return_invalid_values(
        self,
    ) -> None:
        self._login_as_vpa()

        invalid_budgets = [
            "-0.01",
            "-5000",
            "abc",
            "100.123",
            "10000000.01",
            "NaN",
        ]
        for bad_budget in invalid_budgets:
            with self.subTest(bad_budget=bad_budget):
                resp = self.client.post(
                    self.unit_register_url,
                    data={
                        "name": "Valid Unit Name",
                        "supervisor": str(self.supervisor.user_id),
                        "secretary": "",
                        "budget_limit": bad_budget,
                        "request_form_details": "Valid request form details.",
                    },
                    secure=True,
                )
                self.assertEqual(resp.status_code, 400)
                body = resp.content.decode("utf-8")
                self.assertIn(INVALID_VALUES_MESSAGE, body)
                self.assertIn("Valid Unit Name", body)
                self.assertEqual(Unit.objects.count(), 0)

        # Invalid non-budget inputs (empty details, >2000 details, >80 name, non-unit-staff supervisor)
        invalid_payloads = [
            {
                "name": "A" * 81,
                "supervisor": str(self.supervisor.user_id),
                "secretary": "",
                "budget_limit": "100000.00",
                "request_form_details": "Valid details.",
            },
            {
                "name": "Empty Details Unit",
                "supervisor": str(self.supervisor.user_id),
                "secretary": "",
                "budget_limit": "100000.00",
                "request_form_details": "   ",
            },
            {
                "name": "Long Details Unit",
                "supervisor": str(self.supervisor.user_id),
                "secretary": "",
                "budget_limit": "100000.00",
                "request_form_details": "X" * 2001,
            },
            {
                "name": "Wrong Role Supervisor Unit",
                "supervisor": str(self.requester.user_id),
                "secretary": "",
                "budget_limit": "100000.00",
                "request_form_details": "Valid details.",
            },
        ]
        for payload in invalid_payloads:
            with self.subTest(name=payload["name"][:25]):
                resp = self.client.post(
                    self.unit_register_url, data=payload, secure=True
                )
                self.assertEqual(resp.status_code, 400)
                self.assertIn(INVALID_VALUES_MESSAGE, resp.content.decode("utf-8"))
                self.assertEqual(Unit.objects.count(), 0)

    def test_tc004_br01_only_vpa_can_access_or_submit_unit_registration(self) -> None:
        # Unauthenticated redirects to login
        anon_resp = self.client.get(self.unit_register_url, secure=True)
        self.assertEqual(anon_resp.status_code, 302)
        self.assertEqual(anon_resp["Location"], self.login_url)

        # Non-VPA roles are denied with "Access denied." and audited
        for account in (self.requester, self.supervisor):
            with self.subTest(role=account.role):
                self.client.post(self.logout_url, secure=True)
                self.client.post(
                    self.login_url,
                    data={
                        "login_id": account.login_id,
                        "passcode": self.staff_passcode,
                    },
                    secure=True,
                )
                get_resp = self.client.get(self.unit_register_url, secure=True)
                self.assertEqual(get_resp.status_code, 403)
                self.assertEqual(
                    get_resp.content.decode("utf-8"), ACCESS_DENIED_MESSAGE
                )

                post_resp = self.client.post(
                    self.unit_register_url,
                    data={
                        "name": "Unauthorized Unit",
                        "supervisor": str(self.supervisor.user_id),
                        "budget_limit": "100000.00",
                        "request_form_details": "Should be rejected.",
                    },
                    secure=True,
                )
                self.assertEqual(post_resp.status_code, 403)
                self.assertEqual(
                    post_resp.content.decode("utf-8"), ACCESS_DENIED_MESSAGE
                )
                self.assertEqual(Unit.objects.count(), 0)
                self.assertGreaterEqual(
                    AuditLogEntry.objects.filter(
                        action=AuditLogEntry.Action.DENIED_ACCESS,
                        user=account,
                    ).count(),
                    2,
                )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class VPARequesterApprovalTC009Tests(TestCase):
    """TC-009: VPA approves pending requester registration (FR-009, DR-013, CON-02, UC-09, AS-14)."""

    def setUp(self) -> None:
        cache.clear()
        self.vpa_passcode = "Vpa#2026!Approve0009"
        self.requester_passcode = "FacultyPass2026"  # 15 chars per FR-011/FR-013
        self.staff_passcode = "UnitStaff#2026!"

        self.vpa = UserAccount.objects.create(
            login_id="vpa_tc009",
            full_name="Dr. Elena Mendoza",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.pending_requester = UserAccount.objects.create(
            login_id="fac_tc009",
            full_name="Prof. Rosa Delgado",
            passcode_hash=hash_passcode(self.requester_passcode),
            role=UserAccount.Role.REQUESTER,
            affiliation="College of Computer Studies",
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
        )
        self.unit_staff = UserAccount.objects.create(
            login_id="unit_tc009",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )

        self.vpa_login_url = reverse("vpa:login")
        self.vpa_dashboard_url = reverse("vpa:dashboard")
        self.approve_url = reverse(
            "vpa:requester_approve",
            kwargs={"user_id": self.pending_requester.user_id},
        )
        self.login_url = reverse("core:login")
        self.logout_url = reverse("core:logout")
        self.requester_dashboard_url = reverse("requester:dashboard")

    def tearDown(self) -> None:
        cache.clear()

    def _login_as_vpa(self) -> None:
        resp = self.client.post(
            self.vpa_login_url,
            data={"passcode": self.vpa_passcode},
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(resp.status_code, 302)

    def test_tc009_vpa_approves_pending_requester_and_enables_login(self) -> None:
        # Pending requester cannot log in before VPA approval (CON-02)
        pre_login = self.client.post(
            self.login_url,
            data={
                "login_id": self.pending_requester.login_id,
                "passcode": self.requester_passcode,
            },
            secure=True,
        )
        self.assertEqual(pre_login.status_code, 401)

        # VPA sees pending requester on IF-001 dashboard and approves it
        self._login_as_vpa()
        dash_resp = self.client.get(self.vpa_dashboard_url, secure=True)
        self.assertEqual(dash_resp.status_code, 200)
        self.assertContains(dash_resp, self.pending_requester.login_id)
        self.assertContains(dash_resp, self.approve_url)

        approve_resp = self.client.post(
            self.approve_url,
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(approve_resp.status_code, 302)
        self.assertEqual(approve_resp["Location"], self.vpa_dashboard_url)

        self.pending_requester.refresh_from_db()
        self.assertEqual(
            self.pending_requester.account_status,
            UserAccount.AccountStatus.ACTIVE,
        )

        # Audit log records VPA_DECISION (FR-042); no in-app notification sent (AS-14)
        audit = (
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.VPA_DECISION,
                user=self.vpa,
            )
            .order_by("-log_id")
            .first()
        )
        self.assertIsNotNone(audit)
        assert audit is not None
        self.assertEqual(audit.old_value, UserAccount.AccountStatus.PENDING)
        self.assertEqual(audit.new_value, UserAccount.AccountStatus.ACTIVE)
        self.assertEqual(Notification.objects.count(), 0)

        # Approved requester can now log in (FR-013)
        self.client.post(self.logout_url, secure=True)
        post_login = self.client.post(
            self.login_url,
            data={
                "login_id": self.pending_requester.login_id,
                "passcode": self.requester_passcode,
            },
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(post_login.status_code, 302)
        self.assertEqual(post_login["Location"], self.requester_dashboard_url)

    def test_tc009_save_failure_preserves_pending_status_and_shows_exact_error(
        self,
    ) -> None:
        self._login_as_vpa()

        failure_targets = [
            "core.models.UserAccount.save",
            "core.models.AuditLogEntry.objects.create",
        ]
        for target in failure_targets:
            with self.subTest(failure_target=target):
                with patch(target, side_effect=DatabaseError("simulated DB failure")):
                    resp = self.client.post(self.approve_url, secure=True)

                self.assertEqual(resp.status_code, 500)
                self.assertIn(APPROVAL_NOT_SAVED_MESSAGE, resp.content.decode("utf-8"))

                self.pending_requester.refresh_from_db()
                self.assertEqual(
                    self.pending_requester.account_status,
                    UserAccount.AccountStatus.PENDING,
                )

        # Still cannot log in after failed approval
        self.client.post(self.logout_url, secure=True)
        blocked_login = self.client.post(
            self.login_url,
            data={
                "login_id": self.pending_requester.login_id,
                "passcode": self.requester_passcode,
            },
            secure=True,
        )
        self.assertEqual(blocked_login.status_code, 401)

    def test_tc009_invalid_state_not_found_and_role_guards(self) -> None:
        # Unauthenticated redirects to login
        anon_resp = self.client.post(self.approve_url, secure=True)
        self.assertEqual(anon_resp.status_code, 302)
        self.assertEqual(anon_resp["Location"], self.login_url)

        # Non-VPA user receives 403 "Access denied." and status remains PENDING
        self.client.post(
            self.login_url,
            data={
                "login_id": self.unit_staff.login_id,
                "passcode": self.staff_passcode,
            },
            secure=True,
        )
        forbidden = self.client.post(self.approve_url, secure=True)
        self.assertEqual(forbidden.status_code, 403)
        self.assertEqual(forbidden.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
        self.pending_requester.refresh_from_db()
        self.assertEqual(
            self.pending_requester.account_status,
            UserAccount.AccountStatus.PENDING,
        )

        # VPA checks: GET not allowed (405), non-existent ID (404), non-requester ID (404)
        self.client.post(self.logout_url, secure=True)
        self._login_as_vpa()
        self.assertEqual(
            self.client.get(self.approve_url, secure=True).status_code, 405
        )

        missing_url = reverse("vpa:requester_approve", kwargs={"user_id": 999999})
        self.assertEqual(self.client.post(missing_url, secure=True).status_code, 404)

        staff_url = reverse(
            "vpa:requester_approve",
            kwargs={"user_id": self.unit_staff.user_id},
        )
        self.assertEqual(self.client.post(staff_url, secure=True).status_code, 404)

        # Already-active requester returns 409 Conflict
        self.pending_requester.account_status = UserAccount.AccountStatus.ACTIVE
        self.pending_requester.save(update_fields=["account_status"])
        self.assertEqual(
            self.client.post(self.approve_url, secure=True).status_code, 409
        )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class VPARequesterRejectionTC010Tests(TestCase):
    """TC-010: VPA rejects pending requester registration with mandatory reason (FR-010, DR-013, DR-083)."""

    def setUp(self) -> None:
        cache.clear()
        self.vpa_passcode = "Vpa#2026!Reject00010"
        self.requester_passcode = "FacultyPass2026"
        self.staff_passcode = "UnitStaff#2026!"

        self.vpa = UserAccount.objects.create(
            login_id="vpa_tc010",
            full_name="Dr. Elena Mendoza",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.pending_requester = UserAccount.objects.create(
            login_id="fac_tc010",
            full_name="Prof. Tomas Reyes",
            passcode_hash=hash_passcode(self.requester_passcode),
            role=UserAccount.Role.REQUESTER,
            affiliation="College of Arts and Sciences",
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
        )
        self.unit_staff = UserAccount.objects.create(
            login_id="unit_tc010",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )

        self.vpa_login_url = reverse("vpa:login")
        self.vpa_dashboard_url = reverse("vpa:dashboard")
        self.reject_url = reverse(
            "vpa:requester_reject",
            kwargs={"user_id": self.pending_requester.user_id},
        )
        self.login_url = reverse("core:login")
        self.logout_url = reverse("core:logout")

    def tearDown(self) -> None:
        cache.clear()

    def _login_as_vpa(self) -> None:
        resp = self.client.post(
            self.vpa_login_url,
            data={"passcode": self.vpa_passcode},
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(resp.status_code, 302)

    def test_tc010_vpa_rejects_pending_requester_records_reason_and_blocks_login(
        self,
    ) -> None:
        self._login_as_vpa()

        dash_resp = self.client.get(self.vpa_dashboard_url, secure=True)
        self.assertEqual(dash_resp.status_code, 200)
        self.assertContains(dash_resp, self.reject_url)

        reason = "Faculty ID does not match HR roster."
        reject_resp = self.client.post(
            self.reject_url,
            data={"rejection_reason": reason},
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(reject_resp.status_code, 302)
        self.assertEqual(reject_resp["Location"], self.vpa_dashboard_url)

        self.pending_requester.refresh_from_db()
        self.assertEqual(
            self.pending_requester.account_status,
            UserAccount.AccountStatus.REJECTED,
        )
        self.assertEqual(self.pending_requester.rejection_reason, reason)

        # Audit log records VPA_DECISION with rejection reason
        audit = (
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.VPA_DECISION,
                user=self.vpa,
            )
            .order_by("-log_id")
            .first()
        )
        self.assertIsNotNone(audit)
        assert audit is not None
        self.assertEqual(audit.old_value, UserAccount.AccountStatus.PENDING)
        self.assertEqual(audit.new_value, UserAccount.AccountStatus.REJECTED)
        self.assertEqual(audit.reason, reason)

        # Rejected requester cannot log in
        self.client.post(self.logout_url, secure=True)
        blocked_login = self.client.post(
            self.login_url,
            data={
                "login_id": self.pending_requester.login_id,
                "passcode": self.requester_passcode,
            },
            secure=True,
        )
        self.assertEqual(blocked_login.status_code, 401)

    def test_tc010_empty_or_overlong_reason_preserves_pending_and_prompts_vpa(
        self,
    ) -> None:
        self._login_as_vpa()

        for empty_reason in ("", "   ", "\t\n"):
            with self.subTest(empty_reason=repr(empty_reason)):
                resp = self.client.post(
                    self.reject_url,
                    data={"rejection_reason": empty_reason},
                    secure=True,
                )
                self.assertEqual(resp.status_code, 400)
                self.assertIn(
                    REJECTION_REASON_REQUIRED_MESSAGE, resp.content.decode("utf-8")
                )

                self.pending_requester.refresh_from_db()
                self.assertEqual(
                    self.pending_requester.account_status,
                    UserAccount.AccountStatus.PENDING,
                )
                self.assertEqual(self.pending_requester.rejection_reason, "")

        # Over 300 characters rejected
        too_long = "R" * (REJECTION_REASON_MAX_LENGTH + 1)
        resp_long = self.client.post(
            self.reject_url,
            data={"rejection_reason": too_long},
            secure=True,
        )
        self.assertEqual(resp_long.status_code, 400)
        self.assertIn(
            REJECTION_REASON_TOO_LONG_MESSAGE, resp_long.content.decode("utf-8")
        )
        self.pending_requester.refresh_from_db()
        self.assertEqual(
            self.pending_requester.account_status,
            UserAccount.AccountStatus.PENDING,
        )

        # Exact 300-character boundary succeeds
        exact_300 = "R" * REJECTION_REASON_MAX_LENGTH
        resp_ok = self.client.post(
            self.reject_url,
            data={"rejection_reason": exact_300},
            secure=True,
        )
        self.assertEqual(resp_ok.status_code, 302)
        self.pending_requester.refresh_from_db()
        self.assertEqual(
            self.pending_requester.account_status, UserAccount.AccountStatus.REJECTED
        )
        self.assertEqual(self.pending_requester.rejection_reason, exact_300)

    def test_tc010_db_failure_rollback_invalid_state_and_role_guards(self) -> None:
        # Unauthenticated redirects to login
        anon_resp = self.client.post(
            self.reject_url,
            data={"rejection_reason": "Valid reason"},
            secure=True,
        )
        self.assertEqual(anon_resp.status_code, 302)
        self.assertEqual(anon_resp["Location"], self.login_url)

        # Non-VPA role gets 403 "Access denied."
        self.client.post(
            self.login_url,
            data={
                "login_id": self.unit_staff.login_id,
                "passcode": self.staff_passcode,
            },
            secure=True,
        )
        forbidden = self.client.post(
            self.reject_url,
            data={"rejection_reason": "Unauthorized attempt"},
            secure=True,
        )
        self.assertEqual(forbidden.status_code, 403)
        self.assertEqual(forbidden.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
        self.pending_requester.refresh_from_db()
        self.assertEqual(
            self.pending_requester.account_status, UserAccount.AccountStatus.PENDING
        )

        # VPA checks: DB failure rollback
        self.client.post(self.logout_url, secure=True)
        self._login_as_vpa()
        with patch(
            "core.models.AuditLogEntry.objects.create",
            side_effect=DatabaseError("simulated DB failure"),
        ):
            fail_resp = self.client.post(
                self.reject_url,
                data={"rejection_reason": "Valid reason"},
                secure=True,
            )
        self.assertEqual(fail_resp.status_code, 500)
        self.assertIn(REJECTION_NOT_SAVED_MESSAGE, fail_resp.content.decode("utf-8"))
        self.pending_requester.refresh_from_db()
        self.assertEqual(
            self.pending_requester.account_status, UserAccount.AccountStatus.PENDING
        )
        self.assertEqual(self.pending_requester.rejection_reason, "")

        # Method guard (405), missing/non-requester ID (404), already-active conflict (409)
        self.assertEqual(self.client.get(self.reject_url, secure=True).status_code, 405)
        missing_url = reverse("vpa:requester_reject", kwargs={"user_id": 999999})
        self.assertEqual(
            self.client.post(
                missing_url, data={"rejection_reason": "Reason"}, secure=True
            ).status_code,
            404,
        )
        self.pending_requester.account_status = UserAccount.AccountStatus.ACTIVE
        self.pending_requester.save(update_fields=["account_status"])
        self.assertEqual(
            self.client.post(
                self.reject_url,
                data={"rejection_reason": "Too late"},
                secure=True,
            ).status_code,
            409,
        )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class VPAApprovalsScreenFR008Tests(TestCase):
    """FR-008 / CR-046 / TC-008: VPA Approvals Screen listing over-budget, overtime, and pending requester approvals."""

    def setUp(self) -> None:
        cache.clear()
        self.vpa_passcode = "Vpa#2026!Approvals08"
        self.staff_passcode = "UnitStaff#2026!"
        self.requester_passcode = "FacultyPass2026"

        self.office = Office.objects.create(name="College of Nursing")
        self.building = Building.objects.create(name="Loreto Hall")
        self.vpa = UserAccount.objects.create(
            login_id="vpa_fr008",
            full_name="Dr. Elena Mendoza",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.supervisor = UserAccount.objects.create(
            login_id="sup_fr008",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS form.",
            supervisor=self.supervisor,
        )
        self.supervisor.unit = self.unit
        self.supervisor.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="req_fr008",
            full_name="Prof. Private Requester Name",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.crew = CrewMember.objects.create(
            full_name="Private Crew Worker Name",
            trade=CrewMember.Trade.CARPENTRY,
            maintenance_level=2,
            unit=self.unit,
        )
        self.approvals_url = reverse("vpa:approvals")
        self.vpa_dashboard_url = reverse("vpa:dashboard")
        self.vpa_login_url = reverse("vpa:login")
        self.login_url = reverse("core:login")
        self.logout_url = reverse("core:logout")

    def tearDown(self) -> None:
        cache.clear()

    def _login_as_vpa(self) -> None:
        resp = self.client.post(
            self.vpa_login_url,
            data={"passcode": self.vpa_passcode},
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(resp.status_code, 302)

    def test_fr008_approvals_screen_empty_state_and_role_guards(self) -> None:
        # Unauthenticated redirects to login
        anon_resp = self.client.get(self.approvals_url, secure=True)
        self.assertEqual(anon_resp.status_code, 302)

        # Non-VPA roles get 403 Access denied.
        for actor in (self.requester, self.supervisor):
            with self.subTest(role=actor.role):
                self.client.post(self.logout_url, secure=True)
                self.client.post(
                    self.login_url,
                    data={"login_id": actor.login_id, "passcode": self.staff_passcode},
                    secure=True,
                )
                resp = self.client.get(self.approvals_url, secure=True)
                self.assertEqual(resp.status_code, 403)
                self.assertEqual(resp.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)

        # VPA sees empty states cleanly across all three queues
        self.client.post(self.logout_url, secure=True)
        self._login_as_vpa()
        resp = self.client.get(self.approvals_url, secure=True)
        self.assertEqual(resp.status_code, 200)
        body = resp.content.decode("utf-8")
        self.assertIn("No items are currently awaiting VPA approval.", body)
        self.assertIn("No over-budget requests", body)
        self.assertIn("No weekend overtime tasks", body)
        self.assertIn("No pending requester registrations", body)
        self.assertNotIn("<tbody>", body)

    def test_fr008_approvals_screen_lists_over_budget_and_overtime_without_pii(self) -> None:
        over_budget_req = ServiceRequest.objects.create(
            request_number="SR-2026-71001",
            job_type=ServiceRequest.JobType.OFFICE_RENOVATION,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Major auditorium floor renovation.",
            room_number="101",
            status=ServiceRequest.Status.FOR_VPA_APPROVAL,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        Task.objects.create(
            description="Auditorium floor replacement",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.SIGNIFICANT,
            priority_level=4,
            estimated_total_cost=Decimal("180000.00"),
            planned_start=date(2026, 12, 7),
            planned_end=date(2026, 12, 10),
            status=Task.Status.AWAITING_APPROVAL,
            overtime_status=Task.OvertimeStatus.NOT_NEEDED,
            request=over_budget_req,
        )

        overtime_req = ServiceRequest.objects.create(
            request_number="SR-2026-71002",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Weekend water line maintenance.",
            room_number="202",
            status=ServiceRequest.Status.SUBMITTED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        overtime_task = Task.objects.create(
            description="Weekend main valve replacement",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("4500.00"),
            planned_start=date(2026, 12, 5),
            planned_end=date(2026, 12, 6),
            status=Task.Status.PENDING,
            overtime_status=Task.OvertimeStatus.AWAITING_VPA,
            request=overtime_req,
        )
        TaskAssignment.objects.create(task=overtime_task, crew=self.crew)

        pending_requester = UserAccount.objects.create(
            login_id="fac_tc008",
            full_name="Prof. Clara Villanueva",
            passcode_hash=hash_passcode(self.requester_passcode),
            role=UserAccount.Role.REQUESTER,
            affiliation="College of Nursing",
            office=self.office,
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
        )

        # Non-qualifying items that must NOT appear on /vpa/approvals/
        weekday_req = ServiceRequest.objects.create(
            request_number="SR-2026-71003",
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Normal weekday door repair.",
            room_number="103",
            status=ServiceRequest.Status.SUBMITTED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        Task.objects.create(
            description="Regular weekday door hinge fix",
            urgency=Task.Urgency.NOT_URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=1,
            estimated_total_cost=Decimal("500.00"),
            planned_start=date(2026, 12, 7),
            planned_end=date(2026, 12, 7),
            status=Task.Status.PENDING,
            overtime_status=Task.OvertimeStatus.NOT_NEEDED,
            request=weekday_req,
        )
        approved_ot_req = ServiceRequest.objects.create(
            request_number="SR-2026-71004",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Already approved weekend check.",
            room_number="104",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        Task.objects.create(
            description="Approved weekend pipe check",
            urgency=Task.Urgency.NOT_URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=2,
            estimated_total_cost=Decimal("800.00"),
            planned_start=date(2026, 12, 5),
            planned_end=date(2026, 12, 5),
            status=Task.Status.PENDING,
            overtime_status=Task.OvertimeStatus.APPROVED,
            request=approved_ot_req,
        )
        rejected_requester = UserAccount.objects.create(
            login_id="fac_tc008_rej",
            full_name="Prof. Rejected Account",
            passcode_hash=hash_passcode(self.requester_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.REJECTED,
            rejection_reason="Not verified.",
            is_active=True,
        )
        inactive_pending = UserAccount.objects.create(
            login_id="fac_tc008_inact",
            full_name="Prof. Inactive Pending",
            passcode_hash=hash_passcode(self.requester_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=False,
        )
        pending_staff = UserAccount.objects.create(
            login_id="staff_tc008",
            full_name="Engr. Pending Staff",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
        )

        self._login_as_vpa()
        dash_resp = self.client.get(self.vpa_dashboard_url, secure=True)
        self.assertEqual(dash_resp.status_code, 200)
        self.assertContains(dash_resp, self.approvals_url)
        self.assertEqual(dash_resp.context["pending_approvals_count"], 3)

        resp = self.client.get(self.approvals_url, secure=True)
        self.assertEqual(resp.status_code, 200)
        body = resp.content.decode("utf-8")

        # Over-budget request, weekend overtime task, and pending requester registration are listed
        self.assertIn("SR-2026-71001", body)
        self.assertIn("Auditorium floor replacement", body)
        self.assertIn("SR-2026-71002", body)
        self.assertIn("Weekend main valve replacement", body)
        self.assertIn("Awaiting VPA", body)
        self.assertIn(reverse("vpa:overtime_approve", kwargs={"task_id": overtime_task.task_id}), body)
        self.assertIn(reverse("vpa:overtime_decline", kwargs={"task_id": overtime_task.task_id}), body)

        self.assertIn(pending_requester.full_name, body)
        self.assertIn(pending_requester.login_id, body)
        self.assertIn("College of Nursing", body)
        self.assertIn(
            reverse("vpa:requester_approve", kwargs={"user_id": pending_requester.user_id}),
            body,
        )
        self.assertIn(
            reverse("vpa:requester_reject", kwargs={"user_id": pending_requester.user_id}),
            body,
        )

        # Non-qualifying items are NOT listed
        self.assertNotIn("SR-2026-71003", body)
        self.assertNotIn("Regular weekday door hinge fix", body)
        self.assertNotIn("SR-2026-71004", body)
        self.assertNotIn("Approved weekend pipe check", body)
        self.assertNotIn(rejected_requester.full_name, body)
        self.assertNotIn(inactive_pending.full_name, body)
        self.assertNotIn(pending_staff.full_name, body)

        # Privacy check (FR-007 / NFR-008): no requester or crew PII exposed on requests/tasks
        self.assertNotIn(self.requester.full_name, body)
        self.assertNotIn(self.crew.full_name, body)

        # Cancelling overtime removes task from VPA Approvals Screen
        overtime_task.overtime_status = Task.OvertimeStatus.NOT_NEEDED
        overtime_task.save(update_fields=["overtime_status"])
        resp_after_cancel = self.client.get(self.approvals_url, secure=True)
        self.assertEqual(resp_after_cancel.status_code, 200)
        self.assertNotIn("Weekend main valve replacement", resp_after_cancel.content.decode("utf-8"))
        self.assertContains(resp_after_cancel, "No weekend overtime tasks")

    def test_tc008_approvals_screen_partial_queues_and_or_combinations(self) -> None:
        self._login_as_vpa()

        # Case 1: only pending requester registration
        pending_req_user = UserAccount.objects.create(
            login_id="fac_only_08",
            full_name="Prof. Solo Pending",
            passcode_hash=hash_passcode(self.requester_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
        )
        resp = self.client.get(self.approvals_url, secure=True)
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, pending_req_user.full_name)
        self.assertContains(resp, "No over-budget requests")
        self.assertContains(resp, "No weekend overtime tasks")

        # Clean up pending requester, Case 2: only over-budget request
        pending_req_user.account_status = UserAccount.AccountStatus.ACTIVE
        pending_req_user.save(update_fields=["account_status"])

        budget_sr = ServiceRequest.objects.create(
            request_number="SR-2026-71011",
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Only over-budget request.",
            room_number="105",
            status=ServiceRequest.Status.FOR_VPA_APPROVAL,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        Task.objects.create(
            description="Solo over-budget task",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.SIGNIFICANT,
            priority_level=4,
            estimated_total_cost=Decimal("150000.00"),
            planned_start=date(2026, 12, 8),
            planned_end=date(2026, 12, 9),
            status=Task.Status.AWAITING_APPROVAL,
            overtime_status=Task.OvertimeStatus.NOT_NEEDED,
            request=budget_sr,
        )
        resp_budget = self.client.get(self.approvals_url, secure=True)
        self.assertEqual(resp_budget.status_code, 200)
        self.assertContains(resp_budget, "SR-2026-71011")
        self.assertContains(resp_budget, "No weekend overtime tasks")
        self.assertContains(resp_budget, "No pending requester registrations")

        # Clean up over-budget request, Case 3: only overtime task
        budget_sr.status = ServiceRequest.Status.PROCESSED
        budget_sr.save(update_fields=["status"])
        ot_sr = ServiceRequest.objects.create(
            request_number="SR-2026-71012",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Only overtime task.",
            room_number="106",
            status=ServiceRequest.Status.SUBMITTED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        Task.objects.create(
            description="Solo weekend overtime task",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("2000.00"),
            planned_start=date(2026, 12, 12),
            planned_end=date(2026, 12, 12),
            status=Task.Status.PENDING,
            overtime_status=Task.OvertimeStatus.AWAITING_VPA,
            request=ot_sr,
        )
        resp_ot = self.client.get(self.approvals_url, secure=True)
        self.assertEqual(resp_ot.status_code, 200)
        self.assertContains(resp_ot, "Solo weekend overtime task")
        self.assertContains(resp_ot, "No over-budget requests")
        self.assertContains(resp_ot, "No pending requester registrations")

    def test_tc008_centralized_actions_from_approvals_screen_and_safe_next_redirect(self) -> None:
        self._login_as_vpa()

        req_to_approve = UserAccount.objects.create(
            login_id="fac_act_1",
            full_name="Prof. Approve Me",
            passcode_hash=hash_passcode(self.requester_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
        )
        req_to_reject = UserAccount.objects.create(
            login_id="fac_act_2",
            full_name="Prof. Reject Me",
            passcode_hash=hash_passcode(self.requester_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
        )
        req_evil_next = UserAccount.objects.create(
            login_id="fac_act_3",
            full_name="Prof. Safe Redirect",
            passcode_hash=hash_passcode(self.requester_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
        )
        sr1 = ServiceRequest.objects.create(
            request_number="SR-2026-71021",
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Overtime approve test.",
            room_number="201",
            status=ServiceRequest.Status.SUBMITTED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        ot_approve_task = Task.objects.create(
            description="Overtime approve from approvals screen",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("1000.00"),
            planned_start=date(2026, 12, 12),
            planned_end=date(2026, 12, 12),
            status=Task.Status.PENDING,
            overtime_status=Task.OvertimeStatus.AWAITING_VPA,
            request=sr1,
        )
        sr2 = ServiceRequest.objects.create(
            request_number="SR-2026-71022",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Overtime decline test.",
            room_number="202",
            status=ServiceRequest.Status.SUBMITTED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        ot_decline_task = Task.objects.create(
            description="Overtime decline from approvals screen",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("1000.00"),
            planned_start=date(2026, 12, 13),
            planned_end=date(2026, 12, 13),
            status=Task.Status.PENDING,
            overtime_status=Task.OvertimeStatus.AWAITING_VPA,
            request=sr2,
        )

        # Approve requester from Approvals Screen
        resp_app = self.client.post(
            reverse("vpa:requester_approve", kwargs={"user_id": req_to_approve.user_id}),
            data={"next": "approvals"},
            secure=True,
        )
        self.assertEqual(resp_app.status_code, 302)
        self.assertEqual(resp_app["Location"], self.approvals_url)
        req_to_approve.refresh_from_db()
        self.assertEqual(req_to_approve.account_status, UserAccount.AccountStatus.ACTIVE)

        # Blank rejection reason stays on Approvals Screen with inline error
        resp_bad_rej = self.client.post(
            reverse("vpa:requester_reject", kwargs={"user_id": req_to_reject.user_id}),
            data={"next": "approvals", "rejection_reason": "   "},
            secure=True,
        )
        self.assertEqual(resp_bad_rej.status_code, 400)
        self.assertIn(REJECTION_REASON_REQUIRED_MESSAGE, resp_bad_rej.content.decode("utf-8"))
        self.assertIn("Pending requester registrations", resp_bad_rej.content.decode("utf-8"))

        # Valid rejection redirects back to Approvals Screen
        resp_rej = self.client.post(
            reverse("vpa:requester_reject", kwargs={"user_id": req_to_reject.user_id}),
            data={"next": "approvals", "rejection_reason": "Unverified ID."},
            secure=True,
        )
        self.assertEqual(resp_rej.status_code, 302)
        self.assertEqual(resp_rej["Location"], self.approvals_url)
        req_to_reject.refresh_from_db()
        self.assertEqual(req_to_reject.account_status, UserAccount.AccountStatus.REJECTED)
        self.assertEqual(req_to_reject.rejection_reason, "Unverified ID.")

        # Overtime approve & decline redirect back to Approvals Screen
        resp_ot_app = self.client.post(
            reverse("vpa:overtime_approve", kwargs={"task_id": ot_approve_task.task_id}),
            data={"next": "approvals"},
            secure=True,
        )
        self.assertEqual(resp_ot_app.status_code, 302)
        self.assertEqual(resp_ot_app["Location"], self.approvals_url)
        ot_approve_task.refresh_from_db()
        self.assertEqual(ot_approve_task.overtime_status, Task.OvertimeStatus.APPROVED)

        resp_ot_dec = self.client.post(
            reverse("vpa:overtime_decline", kwargs={"task_id": ot_decline_task.task_id}),
            data={"next": "approvals"},
            secure=True,
        )
        self.assertEqual(resp_ot_dec.status_code, 302)
        self.assertEqual(resp_ot_dec["Location"], self.approvals_url)
        ot_decline_task.refresh_from_db()
        self.assertEqual(ot_decline_task.overtime_status, Task.OvertimeStatus.DECLINED)

        # Untrusted next value falls back safely to vpa:dashboard
        resp_evil = self.client.post(
            reverse("vpa:requester_approve", kwargs={"user_id": req_evil_next.user_id}),
            data={"next": "https://evil.example/"},
            secure=True,
        )
        self.assertEqual(resp_evil.status_code, 302)
        self.assertEqual(resp_evil["Location"], self.vpa_dashboard_url)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class VPAOvertimeDecisionTC167Tests(TestCase):
    """TC-167: VPA approves or declines Awaiting VPA overtime (FR-045, FR-042)."""

    def setUp(self) -> None:
        cache.clear()
        self.vpa_passcode = "Vpa#2026!Overtime167"
        self.vpa = UserAccount.objects.create(
            login_id="vpa_tc167",
            full_name="Dr. Elena Mendoza",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.supervisor = UserAccount.objects.create(
            login_id="sup_tc167",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode("UnitPass#2026"),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.secretary = UserAccount.objects.create(
            login_id="sec_tc167",
            full_name="Liza Villanueva",
            passcode_hash=hash_passcode("UnitPass#2026"),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS TC-167",
            budget_limit=Decimal("100000.00"),
            request_form_details="Maintenance and repairs.",
            supervisor=self.supervisor,
            secretary=self.secretary,
        )
        self.supervisor.unit = self.unit
        self.supervisor.save(update_fields=["unit"])
        self.secretary.unit = self.unit
        self.secretary.save(update_fields=["unit"])

        self.office = Office.objects.create(name="Office TC-167")
        self.building = Building.objects.create(name="Building TC-167")
        self.requester = UserAccount.objects.create(
            login_id="req_tc167",
            full_name="Prof. Mario Santos",
            passcode_hash=hash_passcode("RequesterPass#2026"),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.service_request = ServiceRequest.objects.create(
            request_number="SR-2026-16701",
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Repair the weekend damage in the office.",
            room_number="167",
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Repair the office damage.",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.SIGNIFICANT,
            priority_level=4,
            estimated_total_cost=Decimal("50000.00"),
            planned_start=date(2026, 12, 12),
            planned_end=date(2026, 12, 12),
            overtime_status=Task.OvertimeStatus.AWAITING_VPA,
            request=self.service_request,
        )

        self.approve_url = reverse(
            "vpa:overtime_approve", kwargs={"task_id": self.task.task_id}
        )
        self.decline_url = reverse(
            "vpa:overtime_decline", kwargs={"task_id": self.task.task_id}
        )
        self.login_url = reverse("vpa:login")
        self.dashboard_url = reverse("vpa:dashboard")

    def tearDown(self) -> None:
        cache.clear()

    def _login_as_vpa(self) -> None:
        response = self.client.post(
            self.login_url,
            data={"passcode": self.vpa_passcode},
            secure=True,
        )
        self.assertEqual(response.status_code, 302)

    def test_approve_updates_status_audits_and_notifies_secretary(self) -> None:
        self._login_as_vpa()
        response = self.client.post(self.approve_url, secure=True)
        self.assertEqual(response.status_code, 302)

        self.task.refresh_from_db()
        self.assertEqual(self.task.overtime_status, Task.OvertimeStatus.APPROVED)
        audit = AuditLogEntry.objects.get(
            action=AuditLogEntry.Action.VPA_DECISION,
            request=self.service_request,
            user=self.vpa,
        )
        self.assertEqual(audit.old_value, Task.OvertimeStatus.AWAITING_VPA)
        self.assertEqual(audit.new_value, Task.OvertimeStatus.APPROVED)
        notification = Notification.objects.get(
            request=self.service_request,
            user=self.secretary,
        )
        self.assertIn("approved", notification.message)

    def test_decline_updates_status_audits_and_notifies_secretary(self) -> None:
        self._login_as_vpa()
        response = self.client.post(self.decline_url, secure=True)
        self.assertEqual(response.status_code, 302)

        self.task.refresh_from_db()
        self.assertEqual(self.task.overtime_status, Task.OvertimeStatus.DECLINED)
        audit = AuditLogEntry.objects.get(
            action=AuditLogEntry.Action.VPA_DECISION,
            request=self.service_request,
            user=self.vpa,
        )
        self.assertEqual(audit.old_value, Task.OvertimeStatus.AWAITING_VPA)
        self.assertEqual(audit.new_value, Task.OvertimeStatus.DECLINED)

    def test_save_failure_preserves_awaiting_status_and_shows_exact_message(
        self,
    ) -> None:
        self._login_as_vpa()
        with patch(
            "vpa.services.AuditLogEntry.objects.create",
            side_effect=DatabaseError("simulated overtime audit failure"),
        ):
            response = self.client.post(self.approve_url, secure=True)

        self.assertEqual(response.status_code, 500)
        self.assertContains(
            response,
            "Decision not saved. Try again.",
            status_code=500,
        )
        self.task.refresh_from_db()
        self.assertEqual(self.task.overtime_status, Task.OvertimeStatus.AWAITING_VPA)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class VPAOverBudgetApprovalTC005Tests(TestCase):
    """TC-005 / FR-005: VPA approves forwarded over-budget request-tasks."""

    def setUp(self) -> None:
        cache.clear()
        self.vpa_passcode = "Vpa#2026!OverBudget5"  # 20 chars
        self.staff_passcode = "UnitPass#202615"  # 15 chars
        self.req_passcode = "ReqPass#2026!15"  # 15 chars

        self.vpa = UserAccount.objects.create(
            login_id="vpa_tc005",
            full_name="Dr. Elena Mendoza",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.supervisor = UserAccount.objects.create(
            login_id="sup_tc005",
            full_name="Roberto Lim",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.secretary = UserAccount.objects.create(
            login_id="sec_tc005",
            full_name="Ana Reyes",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.office = Office.objects.create(name="College of Engineering TC005")
        self.building = Building.objects.create(name="Uy Building TC005")
        self.requester = UserAccount.objects.create(
            login_id="req_tc005",
            full_name="Liza Tan",
            passcode_hash=hash_passcode(self.req_passcode),
            role=UserAccount.Role.REQUESTER,
            affiliation="Faculty",
            office=self.office,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance TC005",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS maintenance intake.",
            supervisor=self.supervisor,
            secretary=self.secretary,
        )
        self.supervisor.unit = self.unit
        self.supervisor.save(update_fields=["unit"])
        self.secretary.unit = self.unit
        self.secretary.save(update_fields=["unit"])

        self.service_request = ServiceRequest.objects.create(
            request_number="SR-2026-00501",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Replace main hallway water line pipes.",
            room_number="UB-201",
            status=ServiceRequest.Status.FOR_VPA_APPROVAL,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Main water line replacement",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.SIGNIFICANT,
            priority_level=4,
            estimated_total_cost=Decimal("150000.00"),
            planned_start=date(2026, 12, 14),
            planned_end=date(2026, 12, 16),
            status=Task.Status.AWAITING_APPROVAL,
            request=self.service_request,
        )

        self.vpa_login_url = reverse("vpa:login")
        self.core_login_url = reverse("core:login")
        self.dashboard_url = reverse("vpa:dashboard")
        self.approve_url = reverse(
            "vpa:over_budget_approve",
            kwargs={"request_id": self.service_request.request_id},
        )

    def _login_as_vpa(self) -> None:
        response = self.client.post(
            self.vpa_login_url,
            data={"passcode": self.vpa_passcode},
            secure=True,
        )
        self.assertEqual(response.status_code, 302)

    def test_dashboard_displays_forwarded_over_budget_request(self) -> None:
        self._login_as_vpa()
        response = self.client.get(self.dashboard_url, secure=True)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, self.service_request.request_number)
        self.assertContains(response, f"Task #{self.task.task_id}")
        self.assertContains(response, self.approve_url)

    def test_tc005_approve_sets_processed_and_pending_audits_and_notifies_secretary(
        self,
    ) -> None:
        self._login_as_vpa()
        response = self.client.post(self.approve_url, secure=True)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], self.dashboard_url)

        self.service_request.refresh_from_db()
        self.task.refresh_from_db()
        self.assertEqual(self.service_request.status, ServiceRequest.Status.PROCESSED)
        self.assertEqual(self.task.status, Task.Status.PENDING)

        audit = AuditLogEntry.objects.get(
            action=AuditLogEntry.Action.VPA_DECISION,
            request=self.service_request,
            user=self.vpa,
        )
        self.assertEqual(
            audit.old_value,
            f"Request: {ServiceRequest.Status.FOR_VPA_APPROVAL}; "
            f"Task: {Task.Status.AWAITING_APPROVAL}",
        )
        self.assertEqual(
            audit.new_value,
            f"Request: {ServiceRequest.Status.PROCESSED}; "
            f"Task: {Task.Status.PENDING}",
        )

        notification = Notification.objects.get(
            request=self.service_request,
            user=self.secretary,
        )
        self.assertIn(self.service_request.request_number, notification.message)
        self.assertIn(ServiceRequest.Status.PROCESSED, notification.message)
        self.assertIn(Task.Status.PENDING, notification.message)

    def test_tc005_save_failure_rolls_back_and_shows_exact_error_message(self) -> None:
        self._login_as_vpa()
        with patch(
            "vpa.services.AuditLogEntry.objects.create",
            side_effect=DatabaseError("simulated over-budget approval failure"),
        ):
            response = self.client.post(self.approve_url, secure=True)

        self.assertEqual(response.status_code, 500)
        self.assertContains(response, APPROVAL_NOT_SAVED_MESSAGE, status_code=500)

        self.service_request.refresh_from_db()
        self.task.refresh_from_db()
        self.assertEqual(
            self.service_request.status, ServiceRequest.Status.FOR_VPA_APPROVAL
        )
        self.assertEqual(self.task.status, Task.Status.AWAITING_APPROVAL)
        self.assertFalse(
            Notification.objects.filter(request=self.service_request).exists()
        )

    def test_tc005_non_awaiting_request_returns_409_without_changes(self) -> None:
        self.service_request.status = ServiceRequest.Status.SUBMITTED
        self.service_request.save(update_fields=["status"])
        self.task.status = Task.Status.PENDING
        self.task.save(update_fields=["status"])

        self._login_as_vpa()
        response = self.client.post(self.approve_url, secure=True)
        self.assertEqual(response.status_code, 409)

        self.service_request.refresh_from_db()
        self.task.refresh_from_db()
        self.assertEqual(self.service_request.status, ServiceRequest.Status.SUBMITTED)
        self.assertEqual(self.task.status, Task.Status.PENDING)
        self.assertFalse(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.VPA_DECISION,
                request=self.service_request,
            ).exists()
        )
        self.assertFalse(
            Notification.objects.filter(request=self.service_request).exists()
        )

    def test_tc005_missing_request_returns_404(self) -> None:
        self._login_as_vpa()
        missing_url = reverse("vpa:over_budget_approve", kwargs={"request_id": 999999})
        response = self.client.post(missing_url, secure=True)
        self.assertEqual(response.status_code, 404)

    def test_tc005_get_rejected_and_non_vpa_or_anonymous_denied(self) -> None:
        # Anonymous POST redirects to login
        anon_resp = self.client.post(self.approve_url, secure=True)
        self.assertEqual(anon_resp.status_code, 302)

        # Authenticated VPA GET is rejected (POST-only)
        self._login_as_vpa()
        get_resp = self.client.get(self.approve_url, secure=True)
        self.assertEqual(get_resp.status_code, 405)
        self.client.logout()

        # Non-VPA (Requester) POST returns 403 Access denied.
        login_resp = self.client.post(
            self.core_login_url,
            data={"login_id": self.requester.login_id, "passcode": self.req_passcode},
            secure=True,
        )
        self.assertEqual(login_resp.status_code, 302)

        forbidden = self.client.post(self.approve_url, secure=True)
        self.assertEqual(forbidden.status_code, 403)
        self.assertEqual(forbidden.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)

        self.service_request.refresh_from_db()
        self.task.refresh_from_db()
        self.assertEqual(
            self.service_request.status, ServiceRequest.Status.FOR_VPA_APPROVAL
        )
        self.assertEqual(self.task.status, Task.Status.AWAITING_APPROVAL)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class VPAOverBudgetDeclineTC003Tests(TestCase):
    """TC-003 / FR-003: VPA declines forwarded over-budget request-tasks with a mandatory reason."""

    def setUp(self) -> None:
        cache.clear()
        self.vpa_passcode = "Vpa#2026!OverBudget3"  # 20 chars
        self.staff_passcode = "UnitPass#202615"  # 15 chars
        self.req_passcode = "ReqPass#2026!15"  # 15 chars

        self.vpa = UserAccount.objects.create(
            login_id="vpa_tc003",
            full_name="Dr. Elena Mendoza",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.supervisor = UserAccount.objects.create(
            login_id="sup_tc003",
            full_name="Roberto Lim",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.secretary = UserAccount.objects.create(
            login_id="sec_tc003",
            full_name="Ana Reyes",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.office = Office.objects.create(name="College of Engineering TC003")
        self.building = Building.objects.create(name="Uy Building TC003")
        self.requester = UserAccount.objects.create(
            login_id="req_tc003",
            full_name="Liza Tan",
            passcode_hash=hash_passcode(self.req_passcode),
            role=UserAccount.Role.REQUESTER,
            affiliation="Faculty",
            office=self.office,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance TC003",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS maintenance intake.",
            supervisor=self.supervisor,
            secretary=self.secretary,
        )
        self.supervisor.unit = self.unit
        self.supervisor.save(update_fields=["unit"])
        self.secretary.unit = self.unit
        self.secretary.save(update_fields=["unit"])

        self.service_request = ServiceRequest.objects.create(
            request_number="SR-2026-00301",
            job_type=ServiceRequest.JobType.OFFICE_RENOVATION,
            work_category=ServiceRequest.WorkCategory.INSTALLATION,
            details="Install full glass partitions in the faculty annex.",
            room_number="UB-301",
            status=ServiceRequest.Status.FOR_VPA_APPROVAL,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Faculty annex partition installation",
            urgency=Task.Urgency.NOT_URGENT,
            cost_class=Task.CostClass.SIGNIFICANT,
            priority_level=2,
            estimated_total_cost=Decimal("250000.00"),
            planned_start=date(2026, 12, 15),
            planned_end=date(2026, 12, 18),
            status=Task.Status.AWAITING_APPROVAL,
            request=self.service_request,
        )

        self.vpa_login_url = reverse("vpa:login")
        self.core_login_url = reverse("core:login")
        self.dashboard_url = reverse("vpa:dashboard")
        self.decline_url = reverse(
            "vpa:over_budget_decline",
            kwargs={"request_id": self.service_request.request_id},
        )

    def _login_as_vpa(self) -> None:
        response = self.client.post(
            self.vpa_login_url,
            data={"passcode": self.vpa_passcode},
            secure=True,
        )
        self.assertEqual(response.status_code, 302)

    def test_dashboard_displays_decline_form_for_over_budget_request(self) -> None:
        self._login_as_vpa()
        response = self.client.get(self.dashboard_url, secure=True)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, self.decline_url)
        self.assertContains(response, 'name="decline_reason"')

    def test_tc003_decline_with_reason_sets_declined_and_discarded_audits_and_notifies_secretary(
        self,
    ) -> None:
        self._login_as_vpa()
        reason = "Exceeds Q4 maintenance budget allocation."
        response = self.client.post(
            self.decline_url,
            data={"decline_reason": f"  {reason}  "},
            secure=True,
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], self.dashboard_url)

        self.service_request.refresh_from_db()
        self.task.refresh_from_db()
        self.assertEqual(self.service_request.status, ServiceRequest.Status.DECLINED)
        self.assertEqual(self.service_request.decline_reason, reason)
        self.assertEqual(self.task.status, Task.Status.DISCARDED)

        audit = AuditLogEntry.objects.get(
            action=AuditLogEntry.Action.VPA_DECISION,
            request=self.service_request,
            user=self.vpa,
        )
        self.assertEqual(
            audit.old_value,
            f"Request: {ServiceRequest.Status.FOR_VPA_APPROVAL}; "
            f"Task: {Task.Status.AWAITING_APPROVAL}",
        )
        self.assertEqual(
            audit.new_value,
            f"Request: {ServiceRequest.Status.DECLINED}; "
            f"Task: {Task.Status.DISCARDED}",
        )
        self.assertEqual(audit.reason, reason)

        notification = Notification.objects.get(
            request=self.service_request,
            user=self.secretary,
        )
        self.assertIn(self.service_request.request_number, notification.message)
        self.assertIn(ServiceRequest.Status.DECLINED, notification.message)
        self.assertIn(Task.Status.DISCARDED, notification.message)

    def test_tc003_empty_reason_keeps_records_unchanged_and_prompts(self) -> None:
        self._login_as_vpa()
        for bad_reason in ("", "   "):
            with self.subTest(decline_reason=bad_reason):
                response = self.client.post(
                    self.decline_url,
                    data={"decline_reason": bad_reason},
                    secure=True,
                )
                self.assertEqual(response.status_code, 400)
                self.assertContains(
                    response,
                    DECLINE_REASON_REQUIRED_MESSAGE,
                    status_code=400,
                )

                self.service_request.refresh_from_db()
                self.task.refresh_from_db()
                self.assertEqual(
                    self.service_request.status, ServiceRequest.Status.FOR_VPA_APPROVAL
                )
                self.assertEqual(self.service_request.decline_reason, "")
                self.assertEqual(self.task.status, Task.Status.AWAITING_APPROVAL)
                self.assertFalse(
                    AuditLogEntry.objects.filter(
                        action=AuditLogEntry.Action.VPA_DECISION,
                        request=self.service_request,
                    ).exists()
                )
                self.assertFalse(
                    Notification.objects.filter(request=self.service_request).exists()
                )

    def test_tc003_reason_exceeding_max_length_returns_400_without_changes(
        self,
    ) -> None:
        self._login_as_vpa()
        response = self.client.post(
            self.decline_url,
            data={"decline_reason": "x" * (DECLINE_REASON_MAX_LENGTH + 1)},
            secure=True,
        )
        self.assertEqual(response.status_code, 400)
        self.assertContains(
            response,
            DECLINE_REASON_TOO_LONG_MESSAGE,
            status_code=400,
        )

        self.service_request.refresh_from_db()
        self.task.refresh_from_db()
        self.assertEqual(
            self.service_request.status, ServiceRequest.Status.FOR_VPA_APPROVAL
        )
        self.assertEqual(self.service_request.decline_reason, "")
        self.assertEqual(self.task.status, Task.Status.AWAITING_APPROVAL)

    def test_tc003_save_failure_rolls_back_and_shows_error_message(self) -> None:
        self._login_as_vpa()
        with patch(
            "vpa.services.AuditLogEntry.objects.create",
            side_effect=DatabaseError("simulated over-budget decline failure"),
        ):
            response = self.client.post(
                self.decline_url,
                data={"decline_reason": "Deferred to next fiscal year."},
                secure=True,
            )

        self.assertEqual(response.status_code, 500)
        self.assertContains(response, DECLINE_NOT_SAVED_MESSAGE, status_code=500)

        self.service_request.refresh_from_db()
        self.task.refresh_from_db()
        self.assertEqual(
            self.service_request.status, ServiceRequest.Status.FOR_VPA_APPROVAL
        )
        self.assertEqual(self.service_request.decline_reason, "")
        self.assertEqual(self.task.status, Task.Status.AWAITING_APPROVAL)
        self.assertFalse(
            Notification.objects.filter(request=self.service_request).exists()
        )

    def test_tc003_missing_returns_404_and_non_awaiting_returns_409(self) -> None:
        self._login_as_vpa()
        missing_url = reverse("vpa:over_budget_decline", kwargs={"request_id": 999999})
        self.assertEqual(
            self.client.post(
                missing_url,
                data={"decline_reason": "Not applicable."},
                secure=True,
            ).status_code,
            404,
        )

        self.service_request.status = ServiceRequest.Status.SUBMITTED
        self.service_request.save(update_fields=["status"])
        self.task.status = Task.Status.PENDING
        self.task.save(update_fields=["status"])

        conflict = self.client.post(
            self.decline_url,
            data={"decline_reason": "Already pending."},
            secure=True,
        )
        self.assertEqual(conflict.status_code, 409)
        self.service_request.refresh_from_db()
        self.task.refresh_from_db()
        self.assertEqual(self.service_request.status, ServiceRequest.Status.SUBMITTED)
        self.assertEqual(self.service_request.decline_reason, "")
        self.assertEqual(self.task.status, Task.Status.PENDING)

    def test_tc003_get_rejected_and_non_vpa_or_anonymous_denied(self) -> None:
        anon_resp = self.client.post(
            self.decline_url,
            data={"decline_reason": "Unauthorized decline."},
            secure=True,
        )
        self.assertEqual(anon_resp.status_code, 302)

        self._login_as_vpa()
        self.assertEqual(
            self.client.get(self.decline_url, secure=True).status_code, 405
        )
        self.client.logout()

        login_resp = self.client.post(
            self.core_login_url,
            data={"login_id": self.requester.login_id, "passcode": self.req_passcode},
            secure=True,
        )
        self.assertEqual(login_resp.status_code, 302)

        forbidden = self.client.post(
            self.decline_url,
            data={"decline_reason": "Unauthorized decline."},
            secure=True,
        )
        self.assertEqual(forbidden.status_code, 403)
        self.assertEqual(forbidden.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)

        self.service_request.refresh_from_db()
        self.task.refresh_from_db()
        self.assertEqual(
            self.service_request.status, ServiceRequest.Status.FOR_VPA_APPROVAL
        )
        self.assertEqual(self.task.status, Task.Status.AWAITING_APPROVAL)
