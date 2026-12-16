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
    DECLINE_NOT_SAVED_MESSAGE,
    DECLINE_REASON_MAX_LENGTH,
    DECLINE_REASON_REQUIRED_MESSAGE,
    DECLINE_REASON_TOO_LONG_MESSAGE,
    INVALID_VALUES_MESSAGE,
    REJECTION_NOT_SAVED_MESSAGE,
    REJECTION_REASON_MAX_LENGTH,
    REJECTION_REASON_REQUIRED_MESSAGE,
    REJECTION_REASON_TOO_LONG_MESSAGE,
    UNIT_ALREADY_EXISTS_MESSAGE,
    UNIT_BUDGET_DEFAULT,
    VPA_COOLDOWN_SECONDS,
    VPA_PASSCODE_LENGTH,
    OverBudgetApprovalError,
    OverBudgetDeclineError,
    approve_over_budget_request,
    decline_over_budget_request,
    get_vpa_unit_view_data,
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

    def _submit_vpa_passcode(self, passcode: str, login_id: str | None = None) -> HttpResponse:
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
                    self.assertEqual(resp.headers.get("Retry-After"), str(VPA_COOLDOWN_SECONDS))

                    blocked = self._submit_vpa_passcode(self.valid_passcode)
                    self.assertEqual(blocked.status_code, 429)
                    self.assertEqual(blocked.headers.get("Retry-After"), str(VPA_COOLDOWN_SECONDS))

                with patch(
                    "vpa.services.timezone.now",
                    return_value=t0 + timedelta(seconds=VPA_COOLDOWN_SECONDS),
                ):
                    allowed = self._submit_vpa_passcode(self.valid_passcode)
                    self.assertEqual(allowed.status_code, 302)
                    self.assertEqual(allowed["Location"], self.vpa_dashboard_url)

    def test_tc002_mismatched_20_char_passcode_denies_audits_and_enforces_5s_cooldown(self) -> None:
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

    def test_tc004_vpa_registers_unit_with_all_fields_and_optional_secretary(self) -> None:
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

    def test_tc004_negative_or_invalid_budget_and_fields_return_invalid_values(self) -> None:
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
                resp = self.client.post(self.unit_register_url, data=payload, secure=True)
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
                    data={"login_id": account.login_id, "passcode": self.staff_passcode},
                    secure=True,
                )
                get_resp = self.client.get(self.unit_register_url, secure=True)
                self.assertEqual(get_resp.status_code, 403)
                self.assertEqual(get_resp.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)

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
                self.assertEqual(post_resp.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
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
        audit = AuditLogEntry.objects.filter(
            action=AuditLogEntry.Action.VPA_DECISION,
            user=self.vpa,
        ).order_by("-log_id").first()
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

    def test_tc009_save_failure_preserves_pending_status_and_shows_exact_error(self) -> None:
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
            data={"login_id": self.unit_staff.login_id, "passcode": self.staff_passcode},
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
        self.assertEqual(self.client.get(self.approve_url, secure=True).status_code, 405)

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
        self.assertEqual(self.client.post(self.approve_url, secure=True).status_code, 409)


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

    def test_tc010_vpa_rejects_pending_requester_records_reason_and_blocks_login(self) -> None:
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
        audit = AuditLogEntry.objects.filter(
            action=AuditLogEntry.Action.VPA_DECISION,
            user=self.vpa,
        ).order_by("-log_id").first()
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

    def test_tc010_empty_or_overlong_reason_preserves_pending_and_prompts_vpa(self) -> None:
        self._login_as_vpa()

        for empty_reason in ("", "   ", "\t\n"):
            with self.subTest(empty_reason=repr(empty_reason)):
                resp = self.client.post(
                    self.reject_url,
                    data={"rejection_reason": empty_reason},
                    secure=True,
                )
                self.assertEqual(resp.status_code, 400)
                self.assertIn(REJECTION_REASON_REQUIRED_MESSAGE, resp.content.decode("utf-8"))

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
        self.assertIn(REJECTION_REASON_TOO_LONG_MESSAGE, resp_long.content.decode("utf-8"))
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
        self.assertEqual(self.pending_requester.account_status, UserAccount.AccountStatus.REJECTED)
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
            data={"login_id": self.unit_staff.login_id, "passcode": self.staff_passcode},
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
        self.assertEqual(self.pending_requester.account_status, UserAccount.AccountStatus.PENDING)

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
        self.assertEqual(self.pending_requester.account_status, UserAccount.AccountStatus.PENDING)
        self.assertEqual(self.pending_requester.rejection_reason, "")

        # Method guard (405), missing/non-requester ID (404), already-active conflict (409)
        self.assertEqual(self.client.get(self.reject_url, secure=True).status_code, 405)
        missing_url = reverse("vpa:requester_reject", kwargs={"user_id": 999999})
        self.assertEqual(
            self.client.post(missing_url, data={"rejection_reason": "Reason"}, secure=True).status_code,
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
class VPAOvertimeDecisionTC167Tests(TestCase):
    """TC-167: VPA approves or declines Awaiting VPA overtime (FR-045, FR-042)."""

    def setUp(self) -> None:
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

        self.approve_url = reverse("vpa:overtime_approve", kwargs={"task_id": self.task.task_id})
        self.decline_url = reverse("vpa:overtime_decline", kwargs={"task_id": self.task.task_id})
        self.login_url = reverse("vpa:login")
        self.dashboard_url = reverse("vpa:dashboard")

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

    def test_save_failure_preserves_awaiting_status_and_shows_exact_message(self) -> None:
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
class VPAApprovalsScreenFR008Tests(TestCase):
    """FR-008 / TC-006 / TC-008: VPA Approvals Screen listing over-budget requests and weekend overtime tasks."""

    def setUp(self) -> None:
        cache.clear()
        self.vpa_passcode = "Vpa#2026!Approvals08"
        self.staff_passcode = "UnitStaff#2026!"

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

        # VPA sees empty states cleanly
        self.client.post(self.logout_url, secure=True)
        self._login_as_vpa()
        resp = self.client.get(self.approvals_url, secure=True)
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "No over-budget requests")
        self.assertContains(resp, "No weekend overtime tasks")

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

        self._login_as_vpa()
        dash_resp = self.client.get(reverse("vpa:dashboard"), secure=True)
        self.assertEqual(dash_resp.status_code, 200)
        self.assertContains(dash_resp, self.approvals_url)

        resp = self.client.get(self.approvals_url, secure=True)
        self.assertEqual(resp.status_code, 200)
        body = resp.content.decode("utf-8")

        # Over-budget request & weekend overtime task are listed
        self.assertIn("SR-2026-71001", body)
        self.assertIn("Auditorium floor replacement", body)
        self.assertIn("SR-2026-71002", body)
        self.assertIn("Weekend main valve replacement", body)
        self.assertIn("Awaiting VPA", body)

        # Normal weekday task is NOT listed
        self.assertNotIn("SR-2026-71003", body)
        self.assertNotIn("Regular weekday door hinge fix", body)

        # Privacy check (FR-007 / NFR-008): no requester or crew PII exposed
        self.assertNotIn(self.requester.full_name, body)
        self.assertNotIn(self.crew.full_name, body)

        # Cancelling overtime removes task from VPA Approvals Screen
        overtime_task.overtime_status = Task.OvertimeStatus.NOT_NEEDED
        overtime_task.save(update_fields=["overtime_status"])
        resp_after_cancel = self.client.get(self.approvals_url, secure=True)
        self.assertEqual(resp_after_cancel.status_code, 200)
        self.assertNotIn("Weekend main valve replacement", resp_after_cancel.content.decode("utf-8"))
        self.assertContains(resp_after_cancel, "No weekend overtime tasks")


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class VPAOverBudgetDeclineTC003Tests(TestCase):
    """TC-003: VPA declines forwarded over-budget request-task with mandatory reason (FR-003, DR-031, FR-042, IF-010)."""

    def setUp(self) -> None:
        cache.clear()
        self.vpa_passcode = "Vpa#2026!Decline0003"
        self.staff_passcode = "UnitStaff#2026!"

        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Uy Building")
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
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.secretary = UserAccount.objects.create(
            login_id="sec_tc003",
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
            login_id="req_tc003",
            full_name="Prof. Private Requester Name",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.service_request = ServiceRequest.objects.create(
            request_number="SR-2026-00301",
            job_type=ServiceRequest.JobType.OFFICE_RENOVATION,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Major structural partition renovation in engineering lab.",
            room_number="301",
            status=ServiceRequest.Status.FOR_VPA_APPROVAL,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Structural lab partition overhaul",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.SIGNIFICANT,
            priority_level=4,
            estimated_total_cost=Decimal("250000.00"),
            planned_start=date(2026, 12, 14),
            planned_end=date(2026, 12, 18),
            status=Task.Status.AWAITING_APPROVAL,
            overtime_status=Task.OvertimeStatus.NOT_NEEDED,
            request=self.service_request,
        )

        self.vpa_login_url = reverse("vpa:login")
        self.approvals_url = reverse("vpa:approvals")
        self.decline_url = reverse(
            "vpa:over_budget_decline",
            kwargs={"request_id": self.service_request.request_id},
        )
        self.login_url = reverse("core:login")
        self.logout_url = reverse("core:logout")
        self.unit_dashboard_url = reverse("unit:dashboard")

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

    def test_tc003_vpa_declines_forwarded_request_task_audits_and_notifies_secretary(self) -> None:
        self._login_as_vpa()

        approvals_resp = self.client.get(self.approvals_url, secure=True)
        self.assertEqual(approvals_resp.status_code, 200)
        self.assertContains(approvals_resp, self.decline_url)
        self.assertNotIn(self.requester.full_name, approvals_resp.content.decode("utf-8"))

        reason = "Exceeds Q4 capital outlay allocation; defer to next fiscal year."
        resp = self.client.post(
            self.decline_url,
            data={"decline_reason": reason},
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], self.approvals_url)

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
            f"Request: {ServiceRequest.Status.FOR_VPA_APPROVAL}; Task: {Task.Status.AWAITING_APPROVAL}",
        )
        self.assertEqual(
            audit.new_value,
            f"Request: {ServiceRequest.Status.DECLINED}; Task: {Task.Status.DISCARDED}",
        )
        self.assertEqual(audit.reason, reason)

        notification = Notification.objects.get(
            user=self.secretary,
            request=self.service_request,
        )
        self.assertLessEqual(len(notification.message), 200)
        self.assertIn(self.service_request.request_number, notification.message)
        self.assertIn("Declined", notification.message)
        self.assertIn("Discarded", notification.message)
        self.assertIn(reason, notification.message)

        after_resp = self.client.get(self.approvals_url, secure=True)
        self.assertEqual(after_resp.status_code, 200)
        after_body = after_resp.content.decode("utf-8")
        self.assertIn("No over-budget requests", after_body)
        self.assertNotIn(self.decline_url, after_body)
        self.assertNotIn(self.task.description, after_body)

        # Unit Secretary sees the decline notification on IF-002 dashboard
        self.client.post(self.logout_url, secure=True)
        sec_login = self.client.post(
            self.login_url,
            data={"login_id": self.secretary.login_id, "passcode": self.staff_passcode},
            secure=True,
        )
        self.assertEqual(sec_login.status_code, 302)
        unit_resp = self.client.get(self.unit_dashboard_url, secure=True)
        self.assertEqual(unit_resp.status_code, 200)
        self.assertContains(unit_resp, notification.message)

    def test_tc003_empty_whitespace_and_overlong_reason_keep_records_unchanged(self) -> None:
        self._login_as_vpa()

        for empty_reason in ("", "   ", "\t\n"):
            with self.subTest(empty_reason=repr(empty_reason)):
                resp = self.client.post(
                    self.decline_url,
                    data={"decline_reason": empty_reason},
                    secure=True,
                )
                self.assertEqual(resp.status_code, 400)
                self.assertIn(DECLINE_REASON_REQUIRED_MESSAGE, resp.content.decode("utf-8"))

                self.service_request.refresh_from_db()
                self.task.refresh_from_db()
                self.assertEqual(
                    self.service_request.status,
                    ServiceRequest.Status.FOR_VPA_APPROVAL,
                )
                self.assertEqual(self.service_request.decline_reason, "")
                self.assertEqual(self.task.status, Task.Status.AWAITING_APPROVAL)
                self.assertEqual(
                    AuditLogEntry.objects.filter(
                        action=AuditLogEntry.Action.VPA_DECISION,
                        request=self.service_request,
                    ).count(),
                    0,
                )
                self.assertEqual(Notification.objects.count(), 0)

        # Over 500 characters rejected
        too_long = "D" * (DECLINE_REASON_MAX_LENGTH + 1)
        resp_long = self.client.post(
            self.decline_url,
            data={"decline_reason": too_long},
            secure=True,
        )
        self.assertEqual(resp_long.status_code, 400)
        body_long = resp_long.content.decode("utf-8")
        self.assertIn(DECLINE_REASON_TOO_LONG_MESSAGE, body_long)
        self.assertIn(too_long, body_long)

        self.service_request.refresh_from_db()
        self.task.refresh_from_db()
        self.assertEqual(self.service_request.status, ServiceRequest.Status.FOR_VPA_APPROVAL)
        self.assertEqual(self.task.status, Task.Status.AWAITING_APPROVAL)

        # Exact 500-character boundary succeeds, truncates audit reason safely to 300 chars and notification to <= 200 chars
        exact_500 = "D" * DECLINE_REASON_MAX_LENGTH
        resp_ok = self.client.post(
            self.decline_url,
            data={"decline_reason": exact_500},
            secure=True,
        )
        self.assertEqual(resp_ok.status_code, 302)

        self.service_request.refresh_from_db()
        self.task.refresh_from_db()
        self.assertEqual(self.service_request.status, ServiceRequest.Status.DECLINED)
        self.assertEqual(self.service_request.decline_reason, exact_500)
        self.assertEqual(self.task.status, Task.Status.DISCARDED)

        audit = AuditLogEntry.objects.get(
            action=AuditLogEntry.Action.VPA_DECISION,
            request=self.service_request,
        )
        self.assertEqual(len(audit.reason), 300)
        self.assertEqual(audit.reason, exact_500[:300])

        notification = Notification.objects.get(
            user=self.secretary,
            request=self.service_request,
        )
        self.assertLessEqual(len(notification.message), 200)
        self.assertIn(self.service_request.request_number, notification.message)
        self.assertIn("Declined", notification.message)

    def test_tc003_db_failure_rolls_back_atomically_and_preserves_records(self) -> None:
        self._login_as_vpa()
        entered_reason = "Budget cannot be approved this quarter."

        failure_targets = [
            "vpa.services.Task.save",
            "vpa.services.AuditLogEntry.objects.create",
            "vpa.services.Notification.objects.create",
        ]
        for target in failure_targets:
            with self.subTest(failure_target=target):
                with patch(target, side_effect=DatabaseError("simulated DB failure")):
                    resp = self.client.post(
                        self.decline_url,
                        data={"decline_reason": entered_reason},
                        secure=True,
                    )

                self.assertEqual(resp.status_code, 500)
                body = resp.content.decode("utf-8")
                self.assertIn(DECLINE_NOT_SAVED_MESSAGE, body)
                self.assertIn(entered_reason, body)

                self.service_request.refresh_from_db()
                self.task.refresh_from_db()
                self.assertEqual(
                    self.service_request.status,
                    ServiceRequest.Status.FOR_VPA_APPROVAL,
                )
                self.assertEqual(self.service_request.decline_reason, "")
                self.assertEqual(self.task.status, Task.Status.AWAITING_APPROVAL)
                self.assertEqual(
                    AuditLogEntry.objects.filter(
                        action=AuditLogEntry.Action.VPA_DECISION,
                        request=self.service_request,
                    ).count(),
                    0,
                )
                self.assertEqual(Notification.objects.count(), 0)

    def test_tc003_invalid_states_not_found_fallback_supervisor_and_role_guards(self) -> None:
        # Unauthenticated POST redirects to login
        anon_resp = self.client.post(
            self.decline_url,
            data={"decline_reason": "Valid reason"},
            secure=True,
        )
        self.assertEqual(anon_resp.status_code, 302)
        self.assertEqual(anon_resp["Location"], self.login_url)

        # Non-VPA roles receive 403 "Access denied." and records stay unchanged
        for actor in (self.requester, self.secretary):
            with self.subTest(role=actor.role):
                self.client.post(self.logout_url, secure=True)
                self.client.post(
                    self.login_url,
                    data={"login_id": actor.login_id, "passcode": self.staff_passcode},
                    secure=True,
                )
                forbidden = self.client.post(
                    self.decline_url,
                    data={"decline_reason": "Unauthorized decline"},
                    secure=True,
                )
                self.assertEqual(forbidden.status_code, 403)
                self.assertEqual(forbidden.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
                self.service_request.refresh_from_db()
                self.task.refresh_from_db()
                self.assertEqual(
                    self.service_request.status,
                    ServiceRequest.Status.FOR_VPA_APPROVAL,
                )
                self.assertEqual(self.task.status, Task.Status.AWAITING_APPROVAL)

        # Direct service guard for non-VPA or inactive VPA
        with self.assertRaises(OverBudgetDeclineError) as ctx:
            decline_over_budget_request(
                vpa_user=self.secretary,
                request_id=self.service_request.request_id,
                decline_reason="Blocked",
            )
        self.assertEqual(ctx.exception.error_code, "invalid_actor")

        self.client.post(self.logout_url, secure=True)
        self._login_as_vpa()

        # GET not allowed (405)
        self.assertEqual(self.client.get(self.decline_url, secure=True).status_code, 405)

        # Missing request_id (404)
        missing_url = reverse("vpa:over_budget_decline", kwargs={"request_id": 999999})
        self.assertEqual(
            self.client.post(missing_url, data={"decline_reason": "Valid"}, secure=True).status_code,
            404,
        )

        # Request without linked task (404)
        no_task_req = ServiceRequest.objects.create(
            request_number="SR-2026-00302",
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Request without a converted task yet.",
            room_number="102",
            status=ServiceRequest.Status.FOR_VPA_APPROVAL,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        no_task_url = reverse(
            "vpa:over_budget_decline",
            kwargs={"request_id": no_task_req.request_id},
        )
        self.assertEqual(
            self.client.post(no_task_url, data={"decline_reason": "No task"}, secure=True).status_code,
            404,
        )

        # Invalid task status -> 409 Conflict
        self.task.status = Task.Status.PENDING
        self.task.save(update_fields=["status"])
        self.assertEqual(
            self.client.post(self.decline_url, data={"decline_reason": "Wrong task status"}, secure=True).status_code,
            409,
        )

        # Invalid request status -> 409 Conflict
        self.task.status = Task.Status.AWAITING_APPROVAL
        self.task.save(update_fields=["status"])
        self.service_request.status = ServiceRequest.Status.SUBMITTED
        self.service_request.save(update_fields=["status"])
        self.assertEqual(
            self.client.post(self.decline_url, data={"decline_reason": "Wrong request status"}, secure=True).status_code,
            409,
        )

        # Unit with no secretary falls back to notifying active supervisor
        self.service_request.status = ServiceRequest.Status.FOR_VPA_APPROVAL
        self.service_request.save(update_fields=["status"])
        self.unit.secretary = None
        self.unit.save(update_fields=["secretary"])

        ok_resp = self.client.post(
            self.decline_url,
            data={"decline_reason": "Declined with supervisor fallback"},
            secure=True,
        )
        self.assertEqual(ok_resp.status_code, 302)
        self.assertTrue(
            Notification.objects.filter(
                user=self.supervisor,
                request=self.service_request,
            ).exists()
        )

        # Re-declining an already-declined request returns 409 Conflict
        self.assertEqual(
            self.client.post(
                self.decline_url,
                data={"decline_reason": "Duplicate decline"},
                secure=True,
            ).status_code,
            409,
        )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class VPAOverBudgetApprovalTC005Tests(TestCase):
    """TC-005: VPA approves forwarded over-budget request-task (FR-005, UC-04, Figure 8.3, FR-042, IF-010)."""

    def setUp(self) -> None:
        cache.clear()
        self.vpa_passcode = "Vpa#2026!Approve0005"
        self.staff_passcode = "UnitStaff#2026!"

        self.office = Office.objects.create(name="College of Education")
        self.building = Building.objects.create(name="Weston Hall")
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
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.secretary = UserAccount.objects.create(
            login_id="sec_tc005",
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
            login_id="req_tc005",
            full_name="Prof. Private Requester Name",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.service_request = ServiceRequest.objects.create(
            request_number="SR-2026-00501",
            job_type=ServiceRequest.JobType.OFFICE_RENOVATION,
            work_category=ServiceRequest.WorkCategory.REPLACEMENT,
            details="Full roof waterproof replacement for Weston Hall wing.",
            room_number="205",
            status=ServiceRequest.Status.FOR_VPA_APPROVAL,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Roof waterproof replacement",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.SIGNIFICANT,
            priority_level=4,
            estimated_total_cost=Decimal("195000.00"),
            planned_start=date(2026, 12, 15),
            planned_end=date(2026, 12, 19),
            status=Task.Status.AWAITING_APPROVAL,
            overtime_status=Task.OvertimeStatus.NOT_NEEDED,
            request=self.service_request,
        )

        self.vpa_login_url = reverse("vpa:login")
        self.approvals_url = reverse("vpa:approvals")
        self.approve_url = reverse(
            "vpa:over_budget_approve",
            kwargs={"request_id": self.service_request.request_id},
        )
        self.login_url = reverse("core:login")
        self.logout_url = reverse("core:logout")
        self.unit_dashboard_url = reverse("unit:dashboard")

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

    def test_tc005_vpa_approves_forwarded_request_task_audits_and_notifies_secretary(self) -> None:
        self._login_as_vpa()

        approvals_resp = self.client.get(self.approvals_url, secure=True)
        self.assertEqual(approvals_resp.status_code, 200)
        self.assertContains(approvals_resp, self.approve_url)
        self.assertNotIn(self.requester.full_name, approvals_resp.content.decode("utf-8"))

        resp = self.client.post(
            self.approve_url,
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], self.approvals_url)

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
            f"Request: {ServiceRequest.Status.FOR_VPA_APPROVAL}; Task: {Task.Status.AWAITING_APPROVAL}",
        )
        self.assertEqual(
            audit.new_value,
            f"Request: {ServiceRequest.Status.PROCESSED}; Task: {Task.Status.PENDING}",
        )

        notification = Notification.objects.get(
            user=self.secretary,
            request=self.service_request,
        )
        self.assertLessEqual(len(notification.message), 200)
        self.assertIn(self.service_request.request_number, notification.message)
        self.assertIn("Processed", notification.message)
        self.assertIn("Pending", notification.message)

        after_resp = self.client.get(self.approvals_url, secure=True)
        self.assertEqual(after_resp.status_code, 200)
        after_body = after_resp.content.decode("utf-8")
        self.assertIn("No over-budget requests", after_body)
        self.assertNotIn(self.approve_url, after_body)
        self.assertNotIn(self.task.description, after_body)

        # Unit Secretary sees the approval notification on IF-002 dashboard
        self.client.post(self.logout_url, secure=True)
        sec_login = self.client.post(
            self.login_url,
            data={"login_id": self.secretary.login_id, "passcode": self.staff_passcode},
            secure=True,
        )
        self.assertEqual(sec_login.status_code, 302)
        unit_resp = self.client.get(self.unit_dashboard_url, secure=True)
        self.assertEqual(unit_resp.status_code, 200)
        self.assertContains(unit_resp, notification.message)

    def test_tc005_save_failure_rolls_back_atomically_and_shows_exact_message(self) -> None:
        self._login_as_vpa()

        failure_targets = [
            "vpa.services.Task.save",
            "vpa.services.AuditLogEntry.objects.create",
            "vpa.services.Notification.objects.create",
        ]
        for target in failure_targets:
            with self.subTest(failure_target=target):
                with patch(target, side_effect=DatabaseError("simulated DB failure")):
                    resp = self.client.post(self.approve_url, secure=True)

                self.assertEqual(resp.status_code, 500)
                self.assertIn(APPROVAL_NOT_SAVED_MESSAGE, resp.content.decode("utf-8"))

                self.service_request.refresh_from_db()
                self.task.refresh_from_db()
                self.assertEqual(
                    self.service_request.status,
                    ServiceRequest.Status.FOR_VPA_APPROVAL,
                )
                self.assertEqual(self.task.status, Task.Status.AWAITING_APPROVAL)
                self.assertEqual(
                    AuditLogEntry.objects.filter(
                        action=AuditLogEntry.Action.VPA_DECISION,
                        request=self.service_request,
                    ).count(),
                    0,
                )
                self.assertEqual(Notification.objects.count(), 0)

    def test_tc005_invalid_states_not_found_fallback_supervisor_and_role_guards(self) -> None:
        # Unauthenticated POST redirects to login
        anon_resp = self.client.post(self.approve_url, secure=True)
        self.assertEqual(anon_resp.status_code, 302)
        self.assertEqual(anon_resp["Location"], self.login_url)

        # Non-VPA roles receive 403 "Access denied." and records stay unchanged
        for actor in (self.requester, self.secretary):
            with self.subTest(role=actor.role):
                self.client.post(self.logout_url, secure=True)
                self.client.post(
                    self.login_url,
                    data={"login_id": actor.login_id, "passcode": self.staff_passcode},
                    secure=True,
                )
                forbidden = self.client.post(self.approve_url, secure=True)
                self.assertEqual(forbidden.status_code, 403)
                self.assertEqual(forbidden.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
                self.service_request.refresh_from_db()
                self.task.refresh_from_db()
                self.assertEqual(
                    self.service_request.status,
                    ServiceRequest.Status.FOR_VPA_APPROVAL,
                )
                self.assertEqual(self.task.status, Task.Status.AWAITING_APPROVAL)

        # Direct service guard for non-VPA actor
        with self.assertRaises(OverBudgetApprovalError) as ctx:
            approve_over_budget_request(
                vpa_user=self.secretary,
                request_id=self.service_request.request_id,
            )
        self.assertEqual(ctx.exception.error_code, "invalid_actor")

        self.client.post(self.logout_url, secure=True)
        self._login_as_vpa()

        # GET not allowed (405)
        self.assertEqual(self.client.get(self.approve_url, secure=True).status_code, 405)

        # Missing request_id (404)
        missing_url = reverse("vpa:over_budget_approve", kwargs={"request_id": 999999})
        self.assertEqual(self.client.post(missing_url, secure=True).status_code, 404)

        # Request without linked task (404)
        no_task_req = ServiceRequest.objects.create(
            request_number="SR-2026-00502",
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Request without a converted task yet.",
            room_number="105",
            status=ServiceRequest.Status.FOR_VPA_APPROVAL,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        no_task_url = reverse(
            "vpa:over_budget_approve",
            kwargs={"request_id": no_task_req.request_id},
        )
        self.assertEqual(self.client.post(no_task_url, secure=True).status_code, 404)

        # Invalid task status -> 409 Conflict
        self.task.status = Task.Status.PENDING
        self.task.save(update_fields=["status"])
        self.assertEqual(self.client.post(self.approve_url, secure=True).status_code, 409)

        # Invalid request status -> 409 Conflict
        self.task.status = Task.Status.AWAITING_APPROVAL
        self.task.save(update_fields=["status"])
        self.service_request.status = ServiceRequest.Status.SUBMITTED
        self.service_request.save(update_fields=["status"])
        self.assertEqual(self.client.post(self.approve_url, secure=True).status_code, 409)

        # Unit with no secretary falls back to notifying active supervisor
        self.service_request.status = ServiceRequest.Status.FOR_VPA_APPROVAL
        self.service_request.save(update_fields=["status"])
        self.unit.secretary = None
        self.unit.save(update_fields=["secretary"])

        ok_resp = self.client.post(self.approve_url, secure=True)
        self.assertEqual(ok_resp.status_code, 302)
        self.assertTrue(
            Notification.objects.filter(
                user=self.supervisor,
                request=self.service_request,
            ).exists()
        )

        # Re-approving an already-processed request returns 409 Conflict
        self.assertEqual(self.client.post(self.approve_url, secure=True).status_code, 409)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class VPAUnitViewTC007Tests(TestCase):
    """TC-007: VPA Unit View grouped by status and priority without requester or crew PII (FR-007, UC-07, BR-002, NFR-008)."""

    def setUp(self) -> None:
        cache.clear()
        self.vpa_passcode = "Vpa#2026!UnitView007"
        self.staff_passcode = "UnitStaff#2026!"

        self.office = Office.objects.create(name="College of Arts and Sciences")
        self.building = Building.objects.create(name="Franklin Hall")
        self.vpa = UserAccount.objects.create(
            login_id="vpa_tc007",
            full_name="Dr. Elena Mendoza",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.supervisor = UserAccount.objects.create(
            login_id="sup_tc007",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.secretary = UserAccount.objects.create(
            login_id="sec_tc007",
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

        self.empty_unit = Unit.objects.create(
            name="Campus Grounds Unit",
            budget_limit=Decimal("50000.00"),
            request_form_details="Grounds form.",
            supervisor=self.supervisor,
        )
        self.other_unit = Unit.objects.create(
            name="Campus Security Unit",
            budget_limit=Decimal("75000.00"),
            request_form_details="Security form.",
            supervisor=self.supervisor,
        )

        self.requester = UserAccount.objects.create(
            login_id="FAC-PRIV-007",
            full_name="Prof. Confidential Requester",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.REQUESTER,
            affiliation="Private Affiliation Text",
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.crew_member = CrewMember.objects.create(
            full_name="Confidential Crew Worker",
            trade=CrewMember.Trade.PLUMBING,
            maintenance_level=3,
            unit=self.unit,
        )

        self.vpa_login_url = reverse("vpa:login")
        self.vpa_dashboard_url = reverse("vpa:dashboard")
        self.unit_view_url = reverse("vpa:unit_view", kwargs={"unit_id": self.unit.unit_id})
        self.empty_unit_view_url = reverse(
            "vpa:unit_view",
            kwargs={"unit_id": self.empty_unit.unit_id},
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

    def test_tc007_vpa_unit_view_lists_requests_and_tasks_by_status_and_priority_without_pii(self) -> None:
        req_low = ServiceRequest.objects.create(
            request_number="SR-2026-00701",
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Tighten loose wooden cabinet latch in room 101.",
            room_number="101",
            status=ServiceRequest.Status.SUBMITTED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        task_low = Task.objects.create(
            description="Low priority cabinet latch fix",
            urgency=Task.Urgency.NOT_URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=1,
            estimated_total_cost=Decimal("500.00"),
            planned_start=date(2026, 12, 14),
            planned_end=date(2026, 12, 14),
            status=Task.Status.PENDING,
            request=req_low,
        )
        TaskAssignment.objects.create(task=task_low, crew=self.crew_member)

        req_high = ServiceRequest.objects.create(
            request_number="SR-2026-00702",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Emergency burst water pipe in ground floor hallway.",
            room_number="102",
            source=ServiceRequest.Source.PHONE,
            is_emergency=True,
            caller_name="Confidential Phone Caller",
            caller_department="Chemistry Dept",
            status=ServiceRequest.Status.SUBMITTED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        Task.objects.create(
            description="High priority burst pipe replacement",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.SIGNIFICANT,
            priority_level=4,
            estimated_total_cost=Decimal("45000.00"),
            planned_start=date(2026, 12, 15),
            planned_end=date(2026, 12, 16),
            status=Task.Status.PENDING,
            request=req_high,
        )

        req_declined = ServiceRequest.objects.create(
            request_number="SR-2026-00703",
            job_type=ServiceRequest.JobType.OFFICE_RENOVATION,
            work_category=ServiceRequest.WorkCategory.OTHERS,
            other_category_text="Full wall reconfiguration",
            details="Reconfigure office walls across second floor.",
            room_number="201",
            status=ServiceRequest.Status.DECLINED,
            decline_reason="Deferred to next budget cycle.",
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        Task.objects.create(
            description="Discarded wall reconfiguration",
            urgency=Task.Urgency.NOT_URGENT,
            cost_class=Task.CostClass.SIGNIFICANT,
            priority_level=2,
            estimated_total_cost=Decimal("220000.00"),
            planned_start=date(2026, 12, 18),
            planned_end=date(2026, 12, 20),
            status=Task.Status.DISCARDED,
            request=req_declined,
        )

        # Record belonging to another unit must not appear in self.unit's view
        other_req = ServiceRequest.objects.create(
            request_number="SR-2026-00799",
            job_type=ServiceRequest.JobType.REPAINTING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Unrelated security unit request.",
            room_number="G1",
            status=ServiceRequest.Status.SUBMITTED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.other_unit,
        )
        Task.objects.create(
            description="Other unit repainting task",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("3000.00"),
            planned_start=date(2026, 12, 14),
            planned_end=date(2026, 12, 15),
            status=Task.Status.PENDING,
            request=other_req,
        )

        # Service-level projection check: no requester/crew PII keys or values
        data = get_vpa_unit_view_data(self.unit.unit_id)
        self.assertIsNotNone(data)
        assert data is not None
        self.assertEqual(data["total_requests"], 3)
        self.assertEqual(data["total_tasks"], 3)
        pending_group = next(g for g in data["task_groups"] if g["status"] == Task.Status.PENDING)
        self.assertEqual(
            [t["priority_level"] for t in pending_group["tasks"]],
            [4, 1],
        )
        for group in data["request_groups"]:
            for row in group["requests"]:
                self.assertNotIn("requester", row)
                self.assertNotIn("requester_id", row)
                self.assertNotIn("caller_name", row)
        for group in data["task_groups"]:
            for row in group["tasks"]:
                self.assertNotIn("crew", row)
                self.assertNotIn("assignments", row)

        self._login_as_vpa()
        dash_resp = self.client.get(self.vpa_dashboard_url, secure=True)
        self.assertEqual(dash_resp.status_code, 200)
        self.assertContains(dash_resp, self.unit_view_url)

        resp = self.client.get(self.unit_view_url, secure=True)
        self.assertEqual(resp.status_code, 200)
        body = resp.content.decode("utf-8")

        # All records for self.unit appear and higher priority precedes lower priority
        for expected in (
            "SR-2026-00701",
            "SR-2026-00702",
            "SR-2026-00703",
            "High priority burst pipe replacement",
            "Low priority cabinet latch fix",
            "Discarded wall reconfiguration",
            "Deferred to next budget cycle.",
        ):
            self.assertIn(expected, body)
        self.assertLess(
            body.index("High priority burst pipe replacement"),
            body.index("Low priority cabinet latch fix"),
        )

        # Other unit's records are excluded
        self.assertNotIn("SR-2026-00799", body)
        self.assertNotIn("Other unit repainting task", body)

        # Zero requester or crew PII exposed (FR-007, NFR-008)
        for pii in (
            self.requester.full_name,
            self.requester.login_id,
            self.requester.affiliation,
            "Confidential Phone Caller",
            self.crew_member.full_name,
        ):
            self.assertNotIn(pii, body)

    def test_tc007_empty_unit_renders_empty_state_without_errors(self) -> None:
        self._login_as_vpa()
        resp = self.client.get(self.empty_unit_view_url, secure=True)
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, self.empty_unit.name)
        self.assertContains(resp, "No service requests for this unit")
        self.assertContains(resp, "No tasks for this unit")

    def test_tc007_br002_role_guards_method_guard_and_not_found(self) -> None:
        # Unauthenticated redirects to login
        anon_resp = self.client.get(self.unit_view_url, secure=True)
        self.assertEqual(anon_resp.status_code, 302)
        self.assertEqual(anon_resp["Location"], self.login_url)

        # Non-VPA roles (even Unit Staff of the same unit) receive 403 "Access denied." (BR-002)
        for actor in (self.requester, self.secretary):
            with self.subTest(role=actor.role):
                self.client.post(self.logout_url, secure=True)
                self.client.post(
                    self.login_url,
                    data={"login_id": actor.login_id, "passcode": self.staff_passcode},
                    secure=True,
                )
                forbidden = self.client.get(self.unit_view_url, secure=True)
                self.assertEqual(forbidden.status_code, 403)
                self.assertEqual(forbidden.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
                self.assertTrue(
                    AuditLogEntry.objects.filter(
                        action=AuditLogEntry.Action.DENIED_ACCESS,
                        user=actor,
                    ).exists()
                )

        self.client.post(self.logout_url, secure=True)
        self._login_as_vpa()

        # Non-existent unit returns 404
        missing_url = reverse("vpa:unit_view", kwargs={"unit_id": 999999})
        self.assertEqual(self.client.get(missing_url, secure=True).status_code, 404)

        # POST not allowed (405)
        self.assertEqual(self.client.post(self.unit_view_url, secure=True).status_code, 405)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class VPAApprovalsScreenTC008Tests(TestCase):
    """TC-008: VPA Approvals Screen lists over-budget requests, overtime tasks, and pending requester registrations (FR-008, CR-046)."""

    def setUp(self) -> None:
        cache.clear()
        self.vpa_passcode = "Vpa#2026!Approve0008"
        self.staff_passcode = "UnitStaff#2026!"

        self.office = Office.objects.create(name="College of Medicine")
        self.building = Building.objects.create(name="Medical Arts Building")
        self.vpa = UserAccount.objects.create(
            login_id="vpa_tc008",
            full_name="Dr. Elena Mendoza",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.supervisor = UserAccount.objects.create(
            login_id="sup_tc008",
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

        self.active_requester = UserAccount.objects.create(
            login_id="req_tc008_active",
            full_name="Prof. Active Requester Hidden",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.crew = CrewMember.objects.create(
            full_name="Hidden Crew Worker TC008",
            trade=CrewMember.Trade.PLUMBING,
            maintenance_level=2,
            unit=self.unit,
        )

        self.vpa_login_url = reverse("vpa:login")
        self.approvals_url = reverse("vpa:approvals")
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

    def test_tc008_approvals_screen_lists_over_budget_overtime_and_pending_registrations(self) -> None:
        over_budget_req = ServiceRequest.objects.create(
            request_number="SR-2026-00801",
            job_type=ServiceRequest.JobType.OFFICE_RENOVATION,
            work_category=ServiceRequest.WorkCategory.REPLACEMENT,
            details="Major laboratory ventilation replacement.",
            room_number="401",
            status=ServiceRequest.Status.FOR_VPA_APPROVAL,
            requester=self.active_requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        Task.objects.create(
            description="Lab ventilation overhaul",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.SIGNIFICANT,
            priority_level=4,
            estimated_total_cost=Decimal("210000.00"),
            planned_start=date(2026, 12, 14),
            planned_end=date(2026, 12, 18),
            status=Task.Status.AWAITING_APPROVAL,
            overtime_status=Task.OvertimeStatus.NOT_NEEDED,
            request=over_budget_req,
        )

        overtime_req = ServiceRequest.objects.create(
            request_number="SR-2026-00802",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Weekend water riser pipe repair.",
            room_number="204",
            status=ServiceRequest.Status.SUBMITTED,
            requester=self.active_requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        overtime_task = Task.objects.create(
            description="Weekend water riser replacement",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("8500.00"),
            planned_start=date(2026, 12, 12),
            planned_end=date(2026, 12, 13),
            status=Task.Status.PENDING,
            overtime_status=Task.OvertimeStatus.AWAITING_VPA,
            request=overtime_req,
        )
        TaskAssignment.objects.create(task=overtime_task, crew=self.crew)

        pending_requester = UserAccount.objects.create(
            login_id="FAC-TC008-PEND",
            full_name="Prof. Clara Santos",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.REQUESTER,
            affiliation="College of Medicine",
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
            office=self.office,
        )
        # Rejected and inactive requesters must NOT appear in pending registrations
        UserAccount.objects.create(
            login_id="FAC-TC008-REJ",
            full_name="Prof. Rejected Applicant",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.REQUESTER,
            affiliation="College of Medicine",
            account_status=UserAccount.AccountStatus.REJECTED,
            rejection_reason="Unverified ID",
            is_active=True,
            office=self.office,
        )
        UserAccount.objects.create(
            login_id="FAC-TC008-INACT",
            full_name="Prof. Inactive Applicant",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.REQUESTER,
            affiliation="College of Medicine",
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=False,
            office=self.office,
        )

        self._login_as_vpa()
        resp = self.client.get(self.approvals_url, secure=True)
        self.assertEqual(resp.status_code, 200)
        body = resp.content.decode("utf-8")

        # All three queues are populated with actionable controls
        self.assertIn("SR-2026-00801", body)
        self.assertIn("Lab ventilation overhaul", body)
        self.assertIn(
            reverse("vpa:over_budget_approve", kwargs={"request_id": over_budget_req.request_id}),
            body,
        )
        self.assertIn(
            reverse("vpa:over_budget_decline", kwargs={"request_id": over_budget_req.request_id}),
            body,
        )

        self.assertIn("SR-2026-00802", body)
        self.assertIn("Weekend water riser replacement", body)
        self.assertIn(
            reverse("vpa:overtime_approve", kwargs={"task_id": overtime_task.task_id}),
            body,
        )
        self.assertIn(
            reverse("vpa:overtime_decline", kwargs={"task_id": overtime_task.task_id}),
            body,
        )

        self.assertIn("Prof. Clara Santos", body)
        self.assertIn("FAC-TC008-PEND", body)
        self.assertIn(
            reverse("vpa:requester_approve", kwargs={"user_id": pending_requester.user_id}),
            body,
        )
        self.assertIn(
            reverse("vpa:requester_reject", kwargs={"user_id": pending_requester.user_id}),
            body,
        )

        # Non-pending requesters and active requester / crew PII are excluded
        self.assertNotIn("Prof. Rejected Applicant", body)
        self.assertNotIn("Prof. Inactive Applicant", body)
        self.assertNotIn(self.active_requester.full_name, body)
        self.assertNotIn(self.crew.full_name, body)

    def test_tc008_empty_state_when_no_items_await_approval(self) -> None:
        self._login_as_vpa()
        resp = self.client.get(self.approvals_url, secure=True)
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "No over-budget requests")
        self.assertContains(resp, "No weekend overtime tasks")
        self.assertContains(resp, "No pending requester registrations")

    def test_tc008_role_and_method_guards(self) -> None:
        anon_resp = self.client.get(self.approvals_url, secure=True)
        self.assertEqual(anon_resp.status_code, 302)
        self.assertEqual(anon_resp["Location"], self.login_url)

        for actor in (self.active_requester, self.supervisor):
            with self.subTest(role=actor.role):
                self.client.post(self.logout_url, secure=True)
                self.client.post(
                    self.login_url,
                    data={"login_id": actor.login_id, "passcode": self.staff_passcode},
                    secure=True,
                )
                forbidden = self.client.get(self.approvals_url, secure=True)
                self.assertEqual(forbidden.status_code, 403)
                self.assertEqual(forbidden.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)

        self.client.post(self.logout_url, secure=True)
        self._login_as_vpa()
        self.assertEqual(self.client.post(self.approvals_url, secure=True).status_code, 405)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class Phase5VPAHTMXOversightTests(TestCase):
    """Phase 5: Verify VPA HTMX approval/decline/reject flows, OOB tally & toasts, and FR-007 zero-PII unit_view."""

    def setUp(self) -> None:
        cache.clear()
        self.vpa_passcode = "Vpa#2026!Phase5Test!"
        self.staff_passcode = "UnitStaff#2026!"
        self.req_passcode = "Requester#2026!"
        self.office = Office.objects.create(name="College of Nursing")
        self.building = Building.objects.create(name="Loreto Hall")
        self.vpa = UserAccount.objects.create(
            login_id="vpa_p5",
            full_name="Dr. Maria Santos",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.supervisor = UserAccount.objects.create(
            login_id="sup_p5",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("50000.00"),
            request_form_details="FMS standard form.",
            supervisor=self.supervisor,
        )
        self.supervisor.unit = self.unit
        self.supervisor.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="FAC-P5-ACTIVE",
            full_name="Prof. Private Requester",
            passcode_hash=hash_passcode(self.req_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.crew = CrewMember.objects.create(
            full_name="Crew Private Member",
            trade=CrewMember.Trade.PLUMBING,
            maintenance_level=3,
            status=CrewMember.Status.AVAILABLE,
            unit=self.unit,
        )

        self.over_budget_req = ServiceRequest.objects.create(
            request_number="SR-2026-05101",
            job_type=ServiceRequest.JobType.OFFICE_RENOVATION,
            work_category=ServiceRequest.WorkCategory.INSTALLATION,
            details="Auditorium ceiling panels replacement.",
            room_number="100",
            status=ServiceRequest.Status.FOR_VPA_APPROVAL,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.over_budget_task = Task.objects.create(
            description="Replace auditorium ceiling panels",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.SIGNIFICANT,
            priority_level=4,
            estimated_total_cost=Decimal("75000.00"),
            planned_start=date(2026, 12, 14),
            planned_end=date(2026, 12, 15),
            status=Task.Status.AWAITING_APPROVAL,
            request=self.over_budget_req,
        )

        self.overtime_req = ServiceRequest.objects.create(
            request_number="SR-2026-05102",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Weekend riser valve repair.",
            room_number="102",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.overtime_task = Task.objects.create(
            description="Weekend riser valve repair",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("2000.00"),
            planned_start=date(2026, 12, 19),
            planned_end=date(2026, 12, 20),
            status=Task.Status.PENDING,
            overtime_status=Task.OvertimeStatus.AWAITING_VPA,
            request=self.overtime_req,
        )
        TaskAssignment.objects.create(task=self.overtime_task, crew=self.crew)

        self.pending_req = UserAccount.objects.create(
            login_id="FAC-P5-PEND",
            full_name="Prof. Pending Applicant",
            passcode_hash=hash_passcode(self.req_passcode),
            role=UserAccount.Role.REQUESTER,
            affiliation="Faculty",
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
            office=self.office,
        )

        login_resp = self.client.post(
            reverse("vpa:login"),
            data={"passcode": self.vpa_passcode},
            secure=True,
        )
        self.assertEqual(login_resp.status_code, 302)

    def tearDown(self) -> None:
        cache.clear()

    def test_htmx_over_budget_decline_validation_and_approve_oob_updates(self) -> None:
        decline_url = reverse("vpa:over_budget_decline", kwargs={"request_id": self.over_budget_req.request_id})
        bad_decline = self.client.post(
            decline_url,
            data={"decline_reason": "", "surface": "approvals"},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(bad_decline.status_code, 400)
        bad_body = bad_decline.content.decode("utf-8")
        self.assertIn('id="over-budget-section"', bad_body)
        self.assertIn('role="alert"', bad_body)
        self.assertNotIn(self.requester.full_name, bad_body)
        self.assertNotIn(self.crew.full_name, bad_body)

        approve_url = reverse("vpa:over_budget_approve", kwargs={"request_id": self.over_budget_req.request_id})
        ok_approve = self.client.post(
            approve_url,
            data={"surface": "approvals"},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(ok_approve.status_code, 200)
        ok_body = ok_approve.content.decode("utf-8")
        self.assertIn('id="over-budget-section"', ok_body)
        self.assertIn("No over-budget requests", ok_body)
        self.assertIn('id="vpa-tally-strip"', ok_body)
        self.assertIn('hx-swap-oob="outerHTML"', ok_body)
        self.assertIn('hx-swap-oob="beforeend"', ok_body)
        self.assertNotIn("<!DOCTYPE html>", ok_body)

    def test_htmx_overtime_and_requester_decisions_oob_updates(self) -> None:
        ot_approve_url = reverse("vpa:overtime_approve", kwargs={"task_id": self.overtime_task.task_id})
        ot_resp = self.client.post(
            ot_approve_url,
            data={"surface": "dashboard"},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(ot_resp.status_code, 200)
        ot_body = ot_resp.content.decode("utf-8")
        self.assertIn('id="overtime-section"', ot_body)
        self.assertIn("No weekend overtime tasks", ot_body)
        self.assertIn('id="vpa-tally-strip"', ot_body)
        self.assertIn('hx-swap-oob="beforeend"', ot_body)
        self.assertNotIn(self.crew.full_name, ot_body)

        reject_url = reverse("vpa:requester_reject", kwargs={"user_id": self.pending_req.user_id})
        bad_reject = self.client.post(
            reject_url,
            data={"rejection_reason": "", "surface": "dashboard"},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(bad_reject.status_code, 400)
        self.assertIn('role="alert"', bad_reject.content.decode("utf-8"))

        approve_url = reverse("vpa:requester_approve", kwargs={"user_id": self.pending_req.user_id})
        ok_req = self.client.post(
            approve_url,
            data={"surface": "dashboard"},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(ok_req.status_code, 200)
        req_body = ok_req.content.decode("utf-8")
        self.assertIn('id="pending-requesters-section"', req_body)
        self.assertIn("No pending requester registrations", req_body)
        self.assertIn('hx-swap-oob="beforeend"', req_body)

    def test_unit_view_status_breakdown_and_zero_pii(self) -> None:
        unit_view_url = reverse("vpa:unit_view", kwargs={"unit_id": self.unit.unit_id})
        resp = self.client.get(unit_view_url, secure=True)
        self.assertEqual(resp.status_code, 200)
        body = resp.content.decode("utf-8")
        self.assertIn("Status breakdown", body)
        self.assertIn("SR-2026-05101", body)
        self.assertIn("SR-2026-05102", body)
        for pii in (
            self.requester.full_name,
            self.requester.login_id,
            self.crew.full_name,
        ):
            self.assertNotIn(pii, body)

