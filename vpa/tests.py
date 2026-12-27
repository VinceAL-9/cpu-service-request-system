"""Unit tests for the VPA administrative interface (IF-011, SRS v3.1)."""

from unittest.mock import patch

from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse

from core.auth import ACCESS_DENIED_MESSAGE, hash_passcode
from core.models import AuditLogEntry, Office, Unit, UserAccount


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
