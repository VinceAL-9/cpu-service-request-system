"""Unit tests for the VPA user-class application (IF-001, TC-002, TC-004)."""

from datetime import timedelta
from decimal import Decimal
from unittest.mock import patch

from django.core.cache import cache
from django.http import HttpResponse
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from core.auth import ACCESS_DENIED_MESSAGE, hash_passcode
from core.models import AuditLogEntry, Unit, UserAccount
from vpa.services import (
    INVALID_VALUES_MESSAGE,
    UNIT_ALREADY_EXISTS_MESSAGE,
    UNIT_BUDGET_DEFAULT,
    VPA_COOLDOWN_SECONDS,
    VPA_PASSCODE_LENGTH,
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
            passcode_hash=hash_passcode("ReqPass#2026"),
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
            data={"login_id": self.requester.login_id, "passcode": "ReqPass#2026"},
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
        self.assertContains(dash_resp, "250000.50")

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
