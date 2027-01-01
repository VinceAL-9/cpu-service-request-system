"""Unit tests for the VPA administrative interface (IF-011, SRS v3.1)."""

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
    EscalationLevel,
    Notification,
    Office,
    PriorityLevel,
    ServiceRequest,
    Task,
    Unit,
    UserAccount,
)

MANILA_TZ = ZoneInfo("Asia/Manila")


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class VPABaselineTests(TestCase):
    """Verify VPA v3.1 baseline routes and login render cleanly."""

    def setUp(self) -> None:
        cache.clear()
        self.vpa_passcode = "Vpa#2026!Secure"
        self.vpa = UserAccount.objects.create(
            login_id="VPA-001",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.sup = UserAccount.objects.create(
            login_id="SUP-001",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hash_passcode("Unit#2026!"),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS intake form.",
            supervisor=self.sup,
        )
        self.sup.unit = self.unit
        self.sup.save(update_fields=["unit"])

    def tearDown(self) -> None:
        cache.clear()

    def test_vpa_login_dashboard_approvals_and_unit_view_smoke(self) -> None:
        resp = self.client.post(
            reverse("vpa:login"),
            data={"login_id": self.vpa.login_id, "passcode": self.vpa_passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], reverse("vpa:dashboard"))
        for url in (
            reverse("vpa:dashboard"),
            reverse("vpa:approvals"),
            reverse("vpa:unit_register"),
            reverse("vpa:unit_view", kwargs={"unit_id": self.unit.unit_id}),
        ):
            self.assertEqual(self.client.get(url, secure=True).status_code, 200)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class VPALoginPasscodeTC182Tests(TestCase):
    """TC-182 / FR-047: VPA login with Employee ID, dynamic passcode, timing parity, and 5s cooldown."""

    def setUp(self) -> None:
        cache.clear()
        self.vpa_passcode = "Vpa#91!" + "a"
        self.vpa = UserAccount.objects.create(
            login_id="VPA-182",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.inactive_vpa = UserAccount.objects.create(
            login_id="VPA-INACT",
            given_name="Luis",
            family_name="Navarro",
            passcode_hash=hash_passcode("Vpa#Inactive1"),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=False,
        )
        self.office = Office.objects.create(name="College of Arts")
        self.requester = UserAccount.objects.create(
            login_id="REQ-182",
            given_name="Ana",
            family_name="Reyes",
            passcode_hash=hash_passcode("Req#182!Pass"),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_vpa_login_page_uses_employee_id_and_dynamic_passcode(self) -> None:
        resp = self.client.get(reverse("vpa:login"), secure=True)
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode("utf-8")
        self.assertIn("Employee ID", html)
        self.assertIn('name="login_id"', html)
        self.assertNotIn("20-character", html)
        self.assertNotIn("Exactly 20 characters", html)
        self.assertNotIn('maxlength="20" autocomplete="current-password"', html)

    def test_valid_dynamic_passcode_rotates_session_and_redirects(self) -> None:
        self.client.get(reverse("vpa:login"), secure=True)
        session_before = self.client.session.session_key
        resp = self.client.post(
            reverse("vpa:login"),
            data={"login_id": self.vpa.login_id, "passcode": self.vpa_passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], reverse("vpa:dashboard"))
        self.assertNotEqual(self.client.session.session_key, session_before)

    def test_missing_fields_returns_400(self) -> None:
        resp = self.client.post(reverse("vpa:login"), data={"login_id": "", "passcode": ""}, secure=True)
        self.assertEqual(resp.status_code, 400)

    def test_unknown_employee_id_calls_dummy_hash_and_returns_401(self) -> None:
        with patch("core.auth.verify_dummy_passcode") as dummy_mock:
            resp = self.client.post(
                reverse("vpa:login"),
                data={"login_id": "NO-SUCH-VPA", "passcode": "Wrong#Pass1"},
                secure=True,
            )
        self.assertEqual(resp.status_code, 401)
        self.assertEqual(resp.get("Retry-After"), "5")
        dummy_mock.assert_called_once()
        self.assertEqual(AuditLogEntry.objects.filter(action=AuditLogEntry.Action.DENIED_ACCESS).count(), 0)

    def test_wrong_passcode_and_inactive_account_return_401_audit_and_429_cooldown(self) -> None:
        resp1 = self.client.post(
            reverse("vpa:login"),
            data={"login_id": self.vpa.login_id, "passcode": "Wrong#Pass1"},
            secure=True,
        )
        self.assertEqual(resp1.status_code, 401)
        self.assertEqual(resp1.get("Retry-After"), "5")
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.vpa,
                action=AuditLogEntry.Action.DENIED_ACCESS,
            ).exists()
        )

        # Immediate retry even with valid credentials must hit 429 cooldown.
        resp2 = self.client.post(
            reverse("vpa:login"),
            data={"login_id": self.vpa.login_id, "passcode": self.vpa_passcode},
            secure=True,
        )
        self.assertEqual(resp2.status_code, 429)
        self.assertTrue(resp2.has_header("Retry-After"))

        # Inactive account is also denied and audited.
        resp_inactive = self.client.post(
            reverse("vpa:login"),
            data={"login_id": self.inactive_vpa.login_id, "passcode": "Vpa#Inactive1"},
            secure=True,
        )
        self.assertEqual(resp_inactive.status_code, 401)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.inactive_vpa,
                action=AuditLogEntry.Action.DENIED_ACCESS,
            ).exists()
        )

    def test_logged_in_non_vpa_blocked_from_vpa_login(self) -> None:
        login_resp = self.client.post(
            reverse("requester:login"),
            data={"login_id": self.requester.login_id, "passcode": "Req#182!Pass"},
            secure=True,
        )
        self.assertEqual(login_resp.status_code, 302)
        resp = self.client.get(reverse("vpa:login"), secure=True)
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.requester,
                action=AuditLogEntry.Action.DENIED_ACCESS,
            ).exists()
        )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class VPAServiceUnitCRUDTC184Tests(TestCase):
    """TC-184 / FR-049: VPA Service Unit register, update, soft deactivate/reactivate, and RBAC."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "UnitCrud#2026!"
        hashed = hash_passcode(self.passcode)
        self.vpa = UserAccount.objects.create(
            login_id="VPA-184",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hashed,
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.director = UserAccount.objects.create(
            login_id="DIR-184",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.sup = UserAccount.objects.create(
            login_id="SUP-184",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.sec = UserAccount.objects.create(
            login_id="SEC-184",
            given_name="Lorna",
            family_name="Santos",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.office = Office.objects.create(name="College of Engineering")
        self.requester = UserAccount.objects.create(
            login_id="REQ-184",
            given_name="Ana",
            family_name="Lim",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )

    def tearDown(self) -> None:
        cache.clear()

    def _login(self, user: UserAccount) -> None:
        self.client.logout()
        self.assertEqual(
            self.client.post(
                reverse("core:login"),
                data={"login_id": user.login_id, "passcode": self.passcode},
                secure=True,
            ).status_code,
            302,
        )

    def test_register_update_deactivate_reactivate_and_audit(self) -> None:
        self._login(self.vpa)
        # Register unit (Under Director, optional secretary omitted)
        resp = self.client.post(
            reverse("vpa:unit_register"),
            data={
                "name": "Facilities Maintenance and Services",
                "supervision_group": Unit.SupervisionGroup.UNDER_DIRECTOR,
                "supervisor": self.sup.user_id,
                "secretary": "",
                "request_form_details": "Handles campus plumbing, electrical, and carpentry.",
            },
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        unit = Unit.objects.get(name="Facilities Maintenance and Services")
        self.assertFalse(hasattr(unit, "budget_limit"))
        self.assertTrue(unit.is_active)
        self.assertEqual(
            AuditLogEntry.objects.filter(
                user=self.vpa,
                action=AuditLogEntry.Action.UNIT_MANAGEMENT,
            ).count(),
            1,
        )

        # Duplicate name (case-insensitive) -> 409 "Unit Already Exists"
        dup = self.client.post(
            reverse("vpa:unit_register"),
            data={
                "name": "facilities maintenance and services",
                "supervision_group": Unit.SupervisionGroup.OTHER_UNITS,
                "supervisor": self.sup.user_id,
                "request_form_details": "Duplicate attempt.",
            },
            secure=True,
        )
        self.assertEqual(dup.status_code, 409)
        self.assertIn("Unit Already Exists", dup.content.decode("utf-8"))

        # Missing/invalid values -> 400 "Invalid Values"
        bad = self.client.post(
            reverse("vpa:unit_register"),
            data={
                "name": "",
                "supervision_group": "INVALID",
                "supervisor": self.sup.user_id,
                "request_form_details": "x" * 2001,
            },
            secure=True,
        )
        self.assertEqual(bad.status_code, 400)
        self.assertIn("Invalid Values", bad.content.decode("utf-8"))

        # Edit unit (add secretary, change group)
        edit_get = self.client.get(reverse("vpa:unit_edit", kwargs={"unit_id": unit.unit_id}), secure=True)
        self.assertEqual(edit_get.status_code, 200)
        edit_post = self.client.post(
            reverse("vpa:unit_edit", kwargs={"unit_id": unit.unit_id}),
            data={
                "name": "FMS Updated",
                "supervision_group": Unit.SupervisionGroup.OTHER_UNITS,
                "supervisor": self.sup.user_id,
                "secretary": self.sec.user_id,
                "request_form_details": "Updated scope description.",
                "is_active": "on",
            },
            secure=True,
        )
        self.assertEqual(edit_post.status_code, 302)
        unit.refresh_from_db()
        self.assertEqual(unit.name, "FMS Updated")
        self.assertEqual(unit.supervision_group, Unit.SupervisionGroup.OTHER_UNITS)
        self.assertEqual(unit.secretary_id, self.sec.user_id)

        # Duplicate name on edit against another unit -> 409
        Unit.objects.create(
            name="Motor Pool",
            supervision_group=Unit.SupervisionGroup.OTHER_UNITS,
            request_form_details="Vehicle fleet.",
            supervisor=self.sup,
        )
        edit_dup = self.client.post(
            reverse("vpa:unit_edit", kwargs={"unit_id": unit.unit_id}),
            data={
                "name": "motor pool",
                "supervision_group": Unit.SupervisionGroup.OTHER_UNITS,
                "supervisor": self.sup.user_id,
                "request_form_details": "Updated.",
                "is_active": "on",
            },
            secure=True,
        )
        self.assertEqual(edit_dup.status_code, 409)
        self.assertIn("Unit Already Exists", edit_dup.content.decode("utf-8"))

        # Soft deactivate & reactivate (row never hard-deleted)
        deact = self.client.post(
            reverse("vpa:unit_toggle_active", kwargs={"unit_id": unit.unit_id}),
            data={"is_active": "false"},
            secure=True,
        )
        self.assertEqual(deact.status_code, 302)
        unit.refresh_from_db()
        self.assertFalse(unit.is_active)

        react = self.client.post(
            reverse("vpa:unit_toggle_active", kwargs={"unit_id": unit.unit_id}),
            data={"is_active": "true"},
            secure=True,
        )
        self.assertEqual(react.status_code, 302)
        unit.refresh_from_db()
        self.assertTrue(unit.is_active)
        self.assertEqual(
            AuditLogEntry.objects.filter(
                user=self.vpa,
                action=AuditLogEntry.Action.UNIT_MANAGEMENT,
            ).count(),
            4,
        )

    def test_atomic_rollback_on_audit_failure(self) -> None:
        from django.db import DatabaseError
        from vpa.services import UnitRegistrationError, register_unit

        with patch("vpa.services.AuditLogEntry.objects.create", side_effect=DatabaseError("audit down")):
            with self.assertRaises(UnitRegistrationError):
                register_unit(
                    vpa_user=self.vpa,
                    name="Rollback Unit",
                    supervisor=self.sup,
                    supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
                    request_form_details="Should roll back cleanly.",
                )
        self.assertFalse(Unit.objects.filter(name="Rollback Unit").exists())

    def test_non_vpa_roles_blocked_from_unit_crud(self) -> None:
        unit = Unit.objects.create(
            name="Protected Unit",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="Protected.",
            supervisor=self.sup,
        )
        self.sup.unit = unit
        self.sup.save(update_fields=["unit"])
        urls = [
            ("GET", reverse("vpa:unit_register")),
            ("GET", reverse("vpa:unit_edit", kwargs={"unit_id": unit.unit_id})),
            ("POST", reverse("vpa:unit_toggle_active", kwargs={"unit_id": unit.unit_id})),
        ]
        for actor in (self.director, self.sup, self.requester):
            self._login(actor)
            for method, url in urls:
                with self.subTest(role=actor.role, method=method, url=url):
                    resp = self.client.post(url, secure=True) if method == "POST" else self.client.get(url, secure=True)
                    self.assertEqual(resp.status_code, 403)
                    self.assertEqual(resp.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
                    self.assertTrue(
                        AuditLogEntry.objects.filter(
                            user=actor,
                            action=AuditLogEntry.Action.DENIED_ACCESS,
                        ).exists()
                    )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class VPARequesterApprovalTC188Tests(TestCase):
    """TC-188 / FR-053: VPA approves pending requester registration (full-page, HTMX, rollback)."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Engineering")
        self.vpa_pass = "Vpa#188!Pass"
        self.req_pass = "Req#188!Pass"
        self.vpa = UserAccount.objects.create(
            login_id="VPA-188",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hash_passcode(self.vpa_pass),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.pending = UserAccount.objects.create(
            login_id="REQ-188",
            given_name="Juan",
            family_name="Dela Cruz",
            passcode_hash=hash_passcode(self.req_pass),
            role=UserAccount.Role.REQUESTER,
            affiliation="Faculty",
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
            office=self.office,
        )
        self.client.post(
            reverse("core:login"),
            data={"login_id": self.vpa.login_id, "passcode": self.vpa_pass},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_vpa_approve_requester_full_page_and_immediate_login(self) -> None:
        page = self.client.get(reverse("vpa:approvals"), secure=True)
        self.assertEqual(page.status_code, 200)
        self.assertIn("Employee ID", page.content.decode("utf-8"))
        self.assertNotIn("Faculty ID", page.content.decode("utf-8"))

        resp = self.client.post(
            reverse("vpa:requester_approve", kwargs={"user_id": self.pending.user_id}),
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        self.pending.refresh_from_db()
        self.assertEqual(self.pending.account_status, UserAccount.AccountStatus.ACTIVE)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.vpa,
                action=AuditLogEntry.Action.VPA_DECISION,
                old_value=UserAccount.AccountStatus.PENDING,
                new_value=UserAccount.AccountStatus.ACTIVE,
            ).exists()
        )
        # Approved requester can immediately log in (FR-057)
        self.client.logout()
        login_resp = self.client.post(
            reverse("requester:login"),
            data={"login_id": self.pending.login_id, "passcode": self.req_pass},
            secure=True,
        )
        self.assertEqual(login_resp.status_code, 302)
        self.assertEqual(login_resp["Location"], reverse("requester:dashboard"))

    def test_vpa_approve_htmx_returns_partial_with_oob_tally_and_toast(self) -> None:
        resp = self.client.post(
            reverse("vpa:requester_approve", kwargs={"user_id": self.pending.user_id}),
            data={"surface": "approvals"},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode("utf-8")
        self.assertIn('id="pending-requesters-section"', html)
        self.assertIn('hx-swap-oob="outerHTML"', html)
        self.assertIn("Approved requester REQ-188.", html)

    def test_vpa_approve_db_failure_rolls_back_with_exact_error(self) -> None:
        from django.db import DatabaseError

        with patch("core.approvals.AuditLogEntry.objects.create", side_effect=DatabaseError("db down")):
            resp = self.client.post(
                reverse("vpa:requester_approve", kwargs={"user_id": self.pending.user_id}),
                headers={"HX-Request": "true"},
                secure=True,
            )
        self.assertEqual(resp.status_code, 500)
        self.assertIn("Approval not saved. Try again.", resp.content.decode("utf-8"))
        self.pending.refresh_from_db()
        self.assertEqual(self.pending.account_status, UserAccount.AccountStatus.PENDING)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class VPARequesterRejectionTC189Tests(TestCase):
    """TC-189 / FR-054: VPA rejects pending requester with mandatory 1..300 char reason."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Engineering")
        self.vpa_pass = "Vpa#189!Pass"
        self.req_pass = "Req#189!Pass"
        self.vpa = UserAccount.objects.create(
            login_id="VPA-189",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hash_passcode(self.vpa_pass),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.pending = UserAccount.objects.create(
            login_id="REQ-189",
            given_name="Pedro",
            family_name="Reyes",
            passcode_hash=hash_passcode(self.req_pass),
            role=UserAccount.Role.REQUESTER,
            affiliation="Faculty",
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
            office=self.office,
        )
        self.client.post(
            reverse("core:login"),
            data={"login_id": self.vpa.login_id, "passcode": self.vpa_pass},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_vpa_reject_requires_non_empty_reason_within_300_chars(self) -> None:
        for bad_reason in ("", "   ", "x" * 301):
            with self.subTest(reason_len=len(bad_reason)):
                resp = self.client.post(
                    reverse("vpa:requester_reject", kwargs={"user_id": self.pending.user_id}),
                    data={"rejection_reason": bad_reason},
                    headers={"HX-Request": "true"},
                    secure=True,
                )
                self.assertEqual(resp.status_code, 400)
                self.pending.refresh_from_db()
                self.assertEqual(self.pending.account_status, UserAccount.AccountStatus.PENDING)

    def test_vpa_reject_valid_reason_saves_audits_and_blocks_login(self) -> None:
        reason = "Unable to verify employment record with HR."
        resp = self.client.post(
            reverse("vpa:requester_reject", kwargs={"user_id": self.pending.user_id}),
            data={"rejection_reason": reason},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        self.pending.refresh_from_db()
        self.assertEqual(self.pending.account_status, UserAccount.AccountStatus.REJECTED)
        self.assertEqual(self.pending.rejection_reason, reason)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.vpa,
                action=AuditLogEntry.Action.VPA_DECISION,
                old_value=UserAccount.AccountStatus.PENDING,
                new_value=UserAccount.AccountStatus.REJECTED,
                reason=reason,
            ).exists()
        )
        self.client.logout()
        login_resp = self.client.post(
            reverse("requester:login"),
            data={"login_id": self.pending.login_id, "passcode": self.req_pass},
            secure=True,
        )
        self.assertEqual(login_resp.status_code, 401)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class VPAOverrideDecisionTC214Tests(TestCase):
    """TC-214 / FR-079: VPA override of Director routing, priority, and approval/decline decisions, notifications, rollback, and RBAC."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")
        self.passcode = "Vpa#214!Pass"
        hashed = hash_passcode(self.passcode)
        self.vpa = UserAccount.objects.create(
            login_id="VPA-214",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hashed,
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.director = UserAccount.objects.create(
            login_id="DIR-214",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.sup_a = UserAccount.objects.create(
            login_id="SUP-214A",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.sec_a = UserAccount.objects.create(
            login_id="SEC-214A",
            given_name="Lorna",
            family_name="Cruz",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_a = Unit.objects.create(
            name="Facilities Maintenance and Services",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.sup_a,
            secretary=self.sec_a,
        )
        self.sup_a.unit = self.unit_a
        self.sup_a.save(update_fields=["unit"])
        self.sec_a.unit = self.unit_a
        self.sec_a.save(update_fields=["unit"])

        self.sup_b = UserAccount.objects.create(
            login_id="SUP-214B",
            given_name="Arturo",
            family_name="Lim",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_b = Unit.objects.create(
            name="Buildings and Grounds Unit",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="BGU form.",
            supervisor=self.sup_b,
        )
        self.sup_b.unit = self.unit_b
        self.sup_b.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="REQ-214",
            given_name="Clara",
            family_name="Santos",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )

        # Director-triaged request + declined task
        self.sr = ServiceRequest.objects.create(
            request_number="SR-2026-02141",
            details="Main hallway lighting circuit upgrade.",
            room_number="101",
            status=ServiceRequest.Status.DECLINED,
            decline_reason="Deferred by Director.",
            request_type=ServiceRequest.RequestType.MAINTENANCE_OPERATIONS,
            triage_category=ServiceRequest.Category.ELECTRICAL,
            triage_priority=PriorityLevel.YELLOW,
            routed_by=self.director,
            triaged_at=datetime(2026, 12, 21, 10, 0, tzinfo=MANILA_TZ),
            target_completion_at=datetime(2027, 1, 4, 9, 0, tzinfo=MANILA_TZ),
            submitted_at=datetime(2026, 12, 21, 9, 0, tzinfo=MANILA_TZ),
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit_a,
        )
        self.task = Task.objects.create(
            description="Upgrade hallway lighting circuit",
            priority_level=PriorityLevel.YELLOW,
            planned_start=datetime(2026, 12, 22, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 12, 24, 17, 0, tzinfo=MANILA_TZ),
            status=Task.Status.DISCARDED,
            request=self.sr,
        )
        self.client.post(
            reverse("vpa:login"),
            data={"login_id": self.vpa.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_vpa_override_approve_reprioritize_reroute_and_decline_persist_audit_and_notify(self) -> None:
        override_url = reverse("vpa:override", kwargs={"request_id": self.sr.request_id})
        get_resp = self.client.get(override_url, secure=True)
        self.assertEqual(get_resp.status_code, 200)
        # Zero requester PII exposed on VPA override page
        self.assertNotIn("Clara Santos", get_resp.content.decode("utf-8"))

        # 1) Override Director's Decline -> Approve + escalate priority to Red
        reason1 = "Safety inspection requires immediate hallway lighting restoration."
        r1 = self.client.post(
            override_url,
            data={
                "decision_action": "approve",
                "priority_level": PriorityLevel.RED,
                "vpa_override_reason": reason1,
            },
            secure=True,
        )
        self.assertEqual(r1.status_code, 302)
        self.sr.refresh_from_db()
        self.task.refresh_from_db()
        self.assertEqual(self.sr.status, ServiceRequest.Status.PROCESSED)
        self.assertEqual(self.sr.decline_reason, "")
        self.assertEqual(self.sr.triage_priority, PriorityLevel.RED)
        self.assertEqual(self.sr.vpa_override_reason, reason1)
        self.assertEqual(self.task.status, Task.Status.PENDING)
        self.assertEqual(self.task.priority_level, PriorityLevel.RED)
        self.assertEqual(self.task.priority_rank, 4)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.vpa,
                request=self.sr,
                action=AuditLogEntry.Action.VPA_OVERRIDE,
                reason=reason1,
            ).exists()
        )
        # Both Unit Director AND Unit A's Secretary notified
        self.assertTrue(Notification.objects.filter(user=self.director, request=self.sr).exists())
        self.assertTrue(Notification.objects.filter(user=self.sec_a, request=self.sr).exists())

        # 2) Override routing from Unit A -> Unit B
        reason2 = "Reassigning execution to Buildings and Grounds Unit."
        r2 = self.client.post(
            override_url,
            data={
                "decision_action": "reroute",
                "unit": self.unit_b.unit_id,
                "priority_level": PriorityLevel.ORANGE,
                "vpa_override_reason": reason2,
            },
            secure=True,
        )
        self.assertEqual(r2.status_code, 302)
        self.sr.refresh_from_db()
        self.task.refresh_from_db()
        self.assertEqual(self.sr.unit_id, self.unit_b.unit_id)
        self.assertEqual(self.sr.triage_priority, PriorityLevel.ORANGE)
        self.assertEqual(self.task.priority_level, PriorityLevel.ORANGE)
        self.assertTrue(Notification.objects.filter(user=self.sup_b, request=self.sr).exists())

        # 3) Override to Declined
        reason3 = "Scope merged into capital renovation contract."
        r3 = self.client.post(
            override_url,
            data={
                "decision_action": "decline",
                "vpa_override_reason": reason3,
            },
            secure=True,
        )
        self.assertEqual(r3.status_code, 302)
        self.sr.refresh_from_db()
        self.task.refresh_from_db()
        self.assertEqual(self.sr.status, ServiceRequest.Status.DECLINED)
        self.assertEqual(self.sr.decline_reason, reason3)
        self.assertEqual(self.task.status, Task.Status.DISCARDED)

    def test_empty_override_reason_and_audit_failure_roll_back_completely(self) -> None:
        override_url = reverse("vpa:override", kwargs={"request_id": self.sr.request_id})
        bad = self.client.post(
            override_url,
            data={
                "decision_action": "approve",
                "vpa_override_reason": "   ",
            },
            secure=True,
        )
        self.assertEqual(bad.status_code, 400)
        self.sr.refresh_from_db()
        self.task.refresh_from_db()
        self.assertEqual(self.sr.status, ServiceRequest.Status.DECLINED)
        self.assertEqual(self.task.status, Task.Status.DISCARDED)

        # Simulated AuditLogEntry DB failure rolls back everything
        with patch("vpa.services.AuditLogEntry.objects.create", side_effect=DatabaseError("audit down")):
            fail = self.client.post(
                override_url,
                data={
                    "decision_action": "approve",
                    "priority_level": PriorityLevel.RED,
                    "vpa_override_reason": "Valid reason that must roll back on audit failure.",
                },
                secure=True,
            )
        self.assertEqual(fail.status_code, 500)
        self.sr.refresh_from_db()
        self.task.refresh_from_db()
        self.assertEqual(self.sr.status, ServiceRequest.Status.DECLINED)
        self.assertEqual(self.sr.triage_priority, PriorityLevel.YELLOW)
        self.assertEqual(self.task.status, Task.Status.DISCARDED)
        self.assertEqual(Notification.objects.count(), 0)

    def test_unit_director_and_other_non_vpa_roles_blocked_with_403_and_audited(self) -> None:
        override_url = reverse("vpa:override", kwargs={"request_id": self.sr.request_id})
        for actor in (self.director, self.sup_a, self.requester):
            with self.subTest(role=actor.role):
                self.client.logout()
                self.client.post(
                    reverse("core:login"),
                    data={"login_id": actor.login_id, "passcode": self.passcode},
                    secure=True,
                )
                for method in ("GET", "POST"):
                    before = AuditLogEntry.objects.filter(
                        user=actor,
                        action=AuditLogEntry.Action.DENIED_ACCESS,
                    ).count()
                    resp = (
                        self.client.post(
                            override_url,
                            data={"decision_action": "approve", "vpa_override_reason": "Unauthorized"},
                            secure=True,
                        )
                        if method == "POST"
                        else self.client.get(override_url, secure=True)
                    )
                    self.assertEqual(resp.status_code, 403)
                    self.assertEqual(resp.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
                    after = AuditLogEntry.objects.filter(
                        user=actor,
                        action=AuditLogEntry.Action.DENIED_ACCESS,
                    ).count()
                    self.assertEqual(after, before + 1)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class VPAEscalatedDeclineTC183Tests(TestCase):
    """TC-183 / FR-048: VPA declines escalated FOR APPROVAL request-task with mandatory reason."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Vpa#183!Pass"
        hashed = hash_passcode(self.passcode)
        self.vpa = UserAccount.objects.create(
            login_id="VPA-183",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hashed,
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.secretary = UserAccount.objects.create(
            login_id="SEC-V183",
            given_name="Lorna",
            family_name="Cruz",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS VPA Decline Unit",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.secretary,
            secretary=self.secretary,
        )
        self.secretary.unit = self.unit
        self.secretary.save(update_fields=["unit"])
        self.office = Office.objects.create(name="College of Law")
        self.building = Building.objects.create(name="New Valentine Hall")
        self.requester = UserAccount.objects.create(
            login_id="REQ-V183",
            given_name="Carlo",
            family_name="Diaz",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.sr = ServiceRequest.objects.create(
            request_number="SR-2026-81831",
            source=ServiceRequest.Source.WEB,
            room_number="102",
            details="Full facade repainting outside capital schedule.",
            status=ServiceRequest.Status.FOR_APPROVAL,
            triage_category=ServiceRequest.Category.EXTERIORS_ENVELOPE,
            triage_priority=PriorityLevel.BLUE,
            escalation_level=EscalationLevel.VPA,
            escalation_reason="Deferred to capital improvement cycle review.",
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Repaint exterior east wing facade.",
            priority_level=PriorityLevel.BLUE,
            planned_start=datetime(2026, 6, 1, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 6, 15, 17, 0, tzinfo=MANILA_TZ),
            status=Task.Status.AWAITING_APPROVAL,
            escalation_level=EscalationLevel.VPA,
            escalation_reason="Deferred to capital improvement cycle review.",
            request=self.sr,
        )
        self.client.post(
            reverse("vpa:login"),
            data={"login_id": self.vpa.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_empty_reason_rejected_and_valid_htmx_decline_updates_oob_tally_and_hides_from_unit(self) -> None:
        url = reverse("vpa:escalated_decline", kwargs={"request_id": self.sr.request_id})
        bad = self.client.post(url, data={"decline_reason": "   "}, headers={"HX-Request": "true"}, secure=True)
        self.assertEqual(bad.status_code, 400)
        self.sr.refresh_from_db()
        self.assertEqual(self.sr.status, ServiceRequest.Status.FOR_APPROVAL)

        reason = "Scheduled under FY 2027 campus-wide exterior refurbishment contract."
        ok = self.client.post(
            url,
            data={"decline_reason": reason, "surface": "approvals"},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(ok.status_code, 200)
        html = ok.content.decode("utf-8")
        self.assertIn('hx-swap-oob="outerHTML"', html)
        self.sr.refresh_from_db()
        self.task.refresh_from_db()
        self.assertEqual(self.sr.status, ServiceRequest.Status.DECLINED)
        self.assertEqual(self.sr.decline_reason, reason)
        self.assertEqual(self.task.status, Task.Status.DISCARDED)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.vpa,
                request=self.sr,
                action=AuditLogEntry.Action.VPA_DECISION,
                reason=reason,
            ).exists()
        )
        self.assertTrue(Notification.objects.filter(user=self.secretary, request=self.sr).exists())


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class VPAEscalatedApproveTC185Tests(TestCase):
    """TC-185 / FR-050: VPA approves escalated FOR APPROVAL request-task with OOB tally/toast and DB rollback."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Vpa#185!Pass"
        hashed = hash_passcode(self.passcode)
        self.vpa = UserAccount.objects.create(
            login_id="VPA-185",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hashed,
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.secretary = UserAccount.objects.create(
            login_id="SEC-V185",
            given_name="Lorna",
            family_name="Cruz",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS VPA Approve Unit",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.secretary,
            secretary=self.secretary,
        )
        self.secretary.unit = self.unit
        self.secretary.save(update_fields=["unit"])
        self.office = Office.objects.create(name="University Gymnasium")
        self.building = Building.objects.create(name="CPU Gymnasium")
        self.requester = UserAccount.objects.create(
            login_id="REQ-V185",
            given_name="Noel",
            family_name="Tan",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.sr = ServiceRequest.objects.create(
            request_number="SR-2026-81851",
            source=ServiceRequest.Source.WEB,
            room_number="COURT",
            details="Emergency scoreboard hoist rigging inspection before tournament.",
            status=ServiceRequest.Status.FOR_APPROVAL,
            triage_category=ServiceRequest.Category.SECURITY_SAFETY,
            triage_priority=PriorityLevel.RED,
            escalation_level=EscalationLevel.VPA,
            escalation_reason="Requires VPA authorization to close gym court for 4 hours.",
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Inspect and re-tension scoreboard hoist cables.",
            priority_level=PriorityLevel.RED,
            planned_start=datetime(2026, 5, 9, 7, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 9, 11, 0, tzinfo=MANILA_TZ),
            status=Task.Status.AWAITING_APPROVAL,
            escalation_level=EscalationLevel.VPA,
            escalation_reason="Requires VPA authorization to close gym court for 4 hours.",
            request=self.sr,
        )
        self.client.post(
            reverse("vpa:login"),
            data={"login_id": self.vpa.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_db_failure_displays_exact_approval_not_saved_and_rolls_back(self) -> None:
        url = reverse("vpa:escalated_approve", kwargs={"request_id": self.sr.request_id})
        with patch("core.approvals.AuditLogEntry.objects.create", side_effect=DatabaseError("db down")):
            fail = self.client.post(url, secure=True)
        self.assertEqual(fail.status_code, 500)
        self.assertIn("Approval not saved. Try again.", fail.content.decode("utf-8"))
        self.sr.refresh_from_db()
        self.task.refresh_from_db()
        self.assertEqual(self.sr.status, ServiceRequest.Status.FOR_APPROVAL)
        self.assertEqual(self.task.status, Task.Status.AWAITING_APPROVAL)

    def test_htmx_approve_releases_to_pending_swaps_oob_tally_and_notifies_secretary(self) -> None:
        url = reverse("vpa:escalated_approve", kwargs={"request_id": self.sr.request_id})
        ok = self.client.post(url, data={"surface": "approvals"}, headers={"HX-Request": "true"}, secure=True)
        self.assertEqual(ok.status_code, 200)
        html = ok.content.decode("utf-8")
        self.assertIn('hx-swap-oob="outerHTML"', html)
        self.sr.refresh_from_db()
        self.task.refresh_from_db()
        self.assertEqual(self.sr.status, ServiceRequest.Status.PROCESSED)
        self.assertEqual(self.task.status, Task.Status.PENDING)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.vpa,
                request=self.sr,
                action=AuditLogEntry.Action.VPA_DECISION,
            ).exists()
        )
        self.assertTrue(Notification.objects.filter(user=self.secretary, request=self.sr).exists())


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class VPAApprovalsScreenTC187Tests(TestCase):
    """TC-187 / FR-052: Shared IF-011 Approvals screen on VPA portal (zero requester/crew PII)."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Vpa#187!Pass"
        hashed = hash_passcode(self.passcode)
        self.vpa = UserAccount.objects.create(
            login_id="VPA-187",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hashed,
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.sup = UserAccount.objects.create(
            login_id="SUP-V187",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS VPA Approvals Unit",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.sup,
        )
        self.sup.unit = self.unit
        self.sup.save(update_fields=["unit"])
        self.office = Office.objects.create(name="Finance Office")
        self.building = Building.objects.create(name="Administration Building")
        self.requester = UserAccount.objects.create(
            login_id="REQ-PII-V187",
            given_name="HiddenRequester",
            family_name="ConfidentialSurname",
            affiliation="HiddenAffiliationV187",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.client.post(
            reverse("vpa:login"),
            data={"login_id": self.vpa.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_vpa_approvals_empty_state_scoping_and_zero_pii(self) -> None:
        from core.models import CrewMember, TaskAssignment

        empty_html = self.client.get(reverse("vpa:approvals"), secure=True).content.decode("utf-8")
        self.assertIn("No escalated requests awaiting approval", empty_html)
        self.assertIn("No pending requester registrations", empty_html)
        self.assertNotIn("Over-budget", empty_html)
        self.assertNotIn("Overtime", empty_html)

        sr_vpa = ServiceRequest.objects.create(
            request_number="SR-2026-81871",
            source=ServiceRequest.Source.WEB,
            room_number="101",
            details="Main transformer bay preventive outage.",
            status=ServiceRequest.Status.FOR_APPROVAL,
            triage_category=ServiceRequest.Category.ELECTRICAL,
            triage_priority=PriorityLevel.ORANGE,
            escalation_level=EscalationLevel.VPA,
            escalation_reason="Campus outage window requires VPA executive approval.",
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit,
        )
        t_vpa = Task.objects.create(
            description="Service main switchgear busbars.",
            priority_level=PriorityLevel.ORANGE,
            planned_start=datetime(2026, 5, 12, 7, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 12, 12, 0, tzinfo=MANILA_TZ),
            status=Task.Status.AWAITING_APPROVAL,
            escalation_level=EscalationLevel.VPA,
            escalation_reason="Campus outage window requires VPA executive approval.",
            request=sr_vpa,
        )
        crew = CrewMember.objects.create(
            given_name="SecretCrew",
            family_name="TechnicianName",
            maintenance_level=3,
            status=CrewMember.Status.OCCUPIED,
            unit=self.unit,
        )
        TaskAssignment.objects.create(task=t_vpa, crew=crew)

        ServiceRequest.objects.create(
            request_number="SR-2026-81872",
            source=ServiceRequest.Source.WEB,
            room_number="103",
            details="Director-level escalation only.",
            status=ServiceRequest.Status.FOR_APPROVAL,
            triage_priority=PriorityLevel.YELLOW,
            escalation_level=EscalationLevel.DIRECTOR,
            escalation_reason="Director queue item.",
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit,
        )

        resp = self.client.get(reverse("vpa:approvals"), secure=True)
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode("utf-8")
        self.assertIn("SR-2026-81871", html)
        self.assertNotIn("SR-2026-81872", html)
        self.assertIn("Campus outage window requires VPA executive approval.", html)
        self.assertIn("Orange · 3–5 days", html)
        self.assertIn("UTC+08:00", html)
        # Zero requester or crew PII on escalated task rows (NFR-016)
        self.assertNotIn("HiddenRequester", html)
        self.assertNotIn("ConfidentialSurname", html)
        self.assertNotIn("REQ-PII-V187", html)
        self.assertNotIn("HiddenAffiliationV187", html)
        self.assertNotIn("SecretCrew", html)
        self.assertNotIn("TechnicianName", html)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class VPAPerformanceViewTC186Tests(TestCase):
    """TC-186 / FR-051: VPA Unit Performance View metrics, status/priority/delay/rating aggregations, and zero requester/crew PII."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Vpa#186!Pass"
        hashed = hash_passcode(self.passcode)
        self.vpa = UserAccount.objects.create(
            login_id="VPA-186",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hashed,
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.sup = UserAccount.objects.create(
            login_id="SUP-186",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_pop = Unit.objects.create(
            name="FMS Performance Unit 186",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.sup,
        )
        self.unit_empty = Unit.objects.create(
            name="FMS Empty Unit 186",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="Empty unit form.",
            supervisor=self.sup,
        )
        self.sup.unit = self.unit_pop
        self.sup.save(update_fields=["unit"])

        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")
        self.requester = UserAccount.objects.create(
            login_id="PII-REQID-186",
            given_name="ConfidentialGiven",
            family_name="ConfidentialFamily",
            affiliation="ConfidentialAffiliation186",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.client.post(
            reverse("vpa:login"),
            data={"login_id": self.vpa.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_empty_unit_and_populated_unit_metrics_with_zero_requester_caller_or_crew_pii(self) -> None:
        from core.models import CrewMember, TaskAssignment
        from vpa.services import get_vpa_unit_view_data

        # 1) Empty unit renders zero counts cleanly
        empty_resp = self.client.get(
            reverse("vpa:unit_view", kwargs={"unit_id": self.unit_empty.unit_id}),
            secure=True,
        )
        self.assertEqual(empty_resp.status_code, 200)
        empty_html = empty_resp.content.decode("utf-8")
        self.assertIn("No tasks recorded for this unit yet.", empty_html)

        # 2) Populate requests, tasks, delays, 1..5 ratings, phone caller PII, and crew PII
        crew = CrewMember.objects.create(
            given_name="SecretCrewGiven",
            family_name="SecretCrewFamily",
            maintenance_level=4,
            status=CrewMember.Status.OCCUPIED,
            unit=self.unit_pop,
        )
        sr1 = ServiceRequest.objects.create(
            request_number="SR-2026-18601",
            source=ServiceRequest.Source.PHONE,
            is_emergency=True,
            caller_name="SecretPhoneCallerName",
            caller_department="Engineering Deanery",
            room_number="101",
            details="Main riser pressure regulator replacement.",
            status=ServiceRequest.Status.PROCESSED,
            triage_priority=PriorityLevel.RED,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit_pop,
        )
        t1 = Task.objects.create(
            description="Replace main pressure regulator valve.",
            priority_level=PriorityLevel.RED,
            planned_start=datetime(2026, 5, 11, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 11, 17, 0, tzinfo=MANILA_TZ),
            actual_start=datetime(2026, 5, 11, 8, 0, tzinfo=MANILA_TZ),
            actual_finish=datetime(2026, 5, 12, 8, 0, tzinfo=MANILA_TZ),
            actual_duration_days="1.00",
            delay_days=2,
            satisfaction_rating=5,
            status=Task.Status.CONFIRMED,
            request=sr1,
        )
        TaskAssignment.objects.create(task=t1, crew=crew)

        sr2 = ServiceRequest.objects.create(
            request_number="SR-2026-18602",
            source=ServiceRequest.Source.WEB,
            room_number="202",
            details="Corridor luminaire rewiring.",
            status=ServiceRequest.Status.PROCESSED,
            triage_priority=PriorityLevel.ORANGE,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit_pop,
        )
        Task.objects.create(
            description="Rewire corridor luminaire circuit.",
            priority_level=PriorityLevel.ORANGE,
            planned_start=datetime(2026, 5, 13, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 13, 17, 0, tzinfo=MANILA_TZ),
            delay_days=0,
            satisfaction_rating=3,
            status=Task.Status.CONFIRMED,
            request=sr2,
        )

        # Service dictionary check: zero PII keys in task projection
        data = get_vpa_unit_view_data(self.unit_pop.unit_id)
        assert data is not None
        self.assertEqual(data["total_requests"], 2)
        self.assertEqual(data["total_tasks"], 2)
        self.assertEqual(data["delayed_tasks_count"], 1)
        self.assertAlmostEqual(float(data["avg_delay_days"]), 1.0)  # type: ignore[arg-type]
        self.assertAlmostEqual(float(data["avg_rating"]), 4.0)  # type: ignore[arg-type]
        for row in data["tasks"]:  # type: ignore[union-attr]
            for forbidden_key in ("requester", "caller_name", "crew", "crew_names", "estimated_total_cost", "urgency"):
                self.assertNotIn(forbidden_key, row)

        # HTTP HTML check: zero PII substrings anywhere in body
        resp = self.client.get(
            reverse("vpa:unit_view", kwargs={"unit_id": self.unit_pop.unit_id}),
            secure=True,
        )
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode("utf-8")
        self.assertIn("SR-2026-18601", html)
        self.assertIn("SR-2026-18602", html)
        self.assertIn("4.0 / 5", html)
        self.assertIn("5 / 5", html)
        self.assertIn("UTC+08:00", html)
        for pii in (
            "ConfidentialGiven",
            "ConfidentialFamily",
            "PII-REQID-186",
            "ConfidentialAffiliation186",
            "SecretPhoneCallerName",
            "SecretCrewGiven",
            "SecretCrewFamily",
        ):
            self.assertNotIn(pii, html)
        for retired in ("Budget limit", "Estimated cost", "Overtime"):
            self.assertNotIn(retired, html)
