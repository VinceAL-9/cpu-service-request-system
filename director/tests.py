"""Unit tests for the Unit Director user-class application (IF-011)."""

from unittest.mock import patch

from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse

from core.auth import ACCESS_DENIED_MESSAGE, hash_passcode
from core.models import AuditLogEntry, Office, Unit, UserAccount


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class DirectorLoginTC182Tests(TestCase):
    """TC-182 / FR-047: Unit Director login with Employee ID, dynamic passcode, and 5s cooldown."""

    def setUp(self) -> None:
        cache.clear()
        self.director_passcode = "Dir#2026!OK"
        self.director = UserAccount.objects.create(
            login_id="DIR-182",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hash_passcode(self.director_passcode),
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.inactive_director = UserAccount.objects.create(
            login_id="DIR-INACT",
            given_name="Rosa",
            family_name="Cruz",
            passcode_hash=hash_passcode("Dir#Inactive1"),
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=False,
        )
        self.vpa = UserAccount.objects.create(
            login_id="VPA-DIR",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hash_passcode("Vpa#2026!Dir"),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.office = Office.objects.create(name="College of Nursing")
        self.requester = UserAccount.objects.create(
            login_id="REQ-DIR",
            given_name="Liza",
            family_name="Santos",
            passcode_hash=hash_passcode("Req#2026!Dir"),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.staff = UserAccount.objects.create(
            login_id="SUP-DIR",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hash_passcode("Sup#2026!Dir"),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS Director Test",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.staff,
        )
        self.staff.unit = self.unit
        self.staff.save(update_fields=["unit"])

    def tearDown(self) -> None:
        cache.clear()

    def test_director_login_page_uses_employee_id_and_no_fixed_length_copy(self) -> None:
        resp = self.client.get(reverse("director:login"), secure=True)
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode("utf-8")
        self.assertIn("Employee ID", html)
        self.assertIn('name="login_id"', html)
        self.assertNotIn("20-character", html)
        self.assertNotIn("15-character", html)

    def test_valid_director_login_rotates_session_and_redirects(self) -> None:
        self.client.get(reverse("director:login"), secure=True)
        session_before = self.client.session.session_key
        resp = self.client.post(
            reverse("director:login"),
            data={"login_id": self.director.login_id, "passcode": self.director_passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], reverse("director:dashboard"))
        self.assertNotEqual(self.client.session.session_key, session_before)

    def test_missing_fields_returns_400(self) -> None:
        resp = self.client.post(reverse("director:login"), data={"login_id": "", "passcode": ""}, secure=True)
        self.assertEqual(resp.status_code, 400)

    def test_unknown_id_wrong_passcode_inactive_and_cooldown(self) -> None:
        with patch("core.auth.verify_dummy_passcode") as dummy_mock:
            unknown = self.client.post(
                reverse("director:login"),
                data={"login_id": "DIR-MISSING", "passcode": "Wrong#Pass1"},
                secure=True,
            )
        self.assertEqual(unknown.status_code, 401)
        dummy_mock.assert_called_once()

        wrong = self.client.post(
            reverse("director:login"),
            data={"login_id": self.director.login_id, "passcode": "Wrong#Pass1"},
            secure=True,
        )
        self.assertEqual(wrong.status_code, 401)
        self.assertEqual(wrong.get("Retry-After"), "5")
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.director,
                action=AuditLogEntry.Action.DENIED_ACCESS,
            ).exists()
        )

        blocked = self.client.post(
            reverse("director:login"),
            data={"login_id": self.director.login_id, "passcode": self.director_passcode},
            secure=True,
        )
        self.assertEqual(blocked.status_code, 429)
        self.assertTrue(blocked.has_header("Retry-After"))

        inactive = self.client.post(
            reverse("director:login"),
            data={"login_id": self.inactive_director.login_id, "passcode": "Dir#Inactive1"},
            secure=True,
        )
        self.assertEqual(inactive.status_code, 401)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.inactive_director,
                action=AuditLogEntry.Action.DENIED_ACCESS,
            ).exists()
        )

    def test_other_logged_in_roles_blocked_from_director_login(self) -> None:
        cases = [
            (self.requester, "Req#2026!Dir"),
            (self.staff, "Sup#2026!Dir"),
            (self.vpa, "Vpa#2026!Dir"),
        ]
        for user, passcode in cases:
            with self.subTest(role=user.role):
                self.client.logout()
                self.client.post(
                    reverse("core:login"),
                    data={"login_id": user.login_id, "passcode": passcode},
                    secure=True,
                )
                resp = self.client.get(reverse("director:login"), secure=True)
                self.assertEqual(resp.status_code, 403)
                self.assertEqual(resp.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
                self.assertTrue(
                    AuditLogEntry.objects.filter(
                        user=user,
                        action=AuditLogEntry.Action.DENIED_ACCESS,
                    ).exists()
                )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class DirectorRequesterApprovalTC188Tests(TestCase):
    """TC-188 / FR-053: Unit Director approves pending requester registration (full-page, HTMX, rollback)."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Nursing")
        self.dir_pass = "Dir#188!Pass"
        self.req_pass = "Req#188!Pass"
        self.director = UserAccount.objects.create(
            login_id="DIR-188",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hash_passcode(self.dir_pass),
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.pending = UserAccount.objects.create(
            login_id="DREQ-188",
            given_name="Maria",
            family_name="Santos",
            passcode_hash=hash_passcode(self.req_pass),
            role=UserAccount.Role.REQUESTER,
            affiliation="Faculty",
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
            office=self.office,
        )
        self.client.post(
            reverse("director:login"),
            data={"login_id": self.director.login_id, "passcode": self.dir_pass},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_director_approves_requester_and_audits_director_decision(self) -> None:
        page = self.client.get(reverse("director:approvals"), secure=True)
        self.assertEqual(page.status_code, 200)
        self.assertIn("Employee ID", page.content.decode("utf-8"))
        self.assertIn("DREQ-188", page.content.decode("utf-8"))

        resp = self.client.post(
            reverse("director:requester_approve", kwargs={"user_id": self.pending.user_id}),
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Approved requester DREQ-188.", resp.content.decode("utf-8"))
        self.pending.refresh_from_db()
        self.assertEqual(self.pending.account_status, UserAccount.AccountStatus.ACTIVE)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.director,
                action=AuditLogEntry.Action.DIRECTOR_DECISION,
                old_value=UserAccount.AccountStatus.PENDING,
                new_value=UserAccount.AccountStatus.ACTIVE,
            ).exists()
        )

        self.client.logout()
        login_resp = self.client.post(
            reverse("requester:login"),
            data={"login_id": self.pending.login_id, "passcode": self.req_pass},
            secure=True,
        )
        self.assertEqual(login_resp.status_code, 302)

    def test_director_approve_db_failure_rolls_back(self) -> None:
        from django.db import DatabaseError

        with patch("core.approvals.AuditLogEntry.objects.create", side_effect=DatabaseError("audit fail")):
            resp = self.client.post(
                reverse("director:requester_approve", kwargs={"user_id": self.pending.user_id}),
                secure=True,
            )
        self.assertEqual(resp.status_code, 500)
        self.assertIn("Approval not saved. Try again.", resp.content.decode("utf-8"))
        self.pending.refresh_from_db()
        self.assertEqual(self.pending.account_status, UserAccount.AccountStatus.PENDING)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class DirectorRequesterRejectionTC189Tests(TestCase):
    """TC-189 / FR-054: Unit Director rejects pending requester with mandatory 1..300 char reason."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Nursing")
        self.dir_pass = "Dir#189!Pass"
        self.req_pass = "Req#189!Pass"
        self.director = UserAccount.objects.create(
            login_id="DIR-189",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hash_passcode(self.dir_pass),
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.pending = UserAccount.objects.create(
            login_id="DREQ-189",
            given_name="Jose",
            family_name="Garcia",
            passcode_hash=hash_passcode(self.req_pass),
            role=UserAccount.Role.REQUESTER,
            affiliation="Faculty",
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
            office=self.office,
        )
        self.client.post(
            reverse("director:login"),
            data={"login_id": self.director.login_id, "passcode": self.dir_pass},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_director_reject_validates_reason_and_saves_audit(self) -> None:
        bad = self.client.post(
            reverse("director:requester_reject", kwargs={"user_id": self.pending.user_id}),
            data={"rejection_reason": "   "},
            secure=True,
        )
        self.assertEqual(bad.status_code, 400)
        self.pending.refresh_from_db()
        self.assertEqual(self.pending.account_status, UserAccount.AccountStatus.PENDING)

        reason = "Account applicant is not a faculty or staff employee."
        ok = self.client.post(
            reverse("director:requester_reject", kwargs={"user_id": self.pending.user_id}),
            data={"rejection_reason": reason},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(ok.status_code, 200)
        self.pending.refresh_from_db()
        self.assertEqual(self.pending.account_status, UserAccount.AccountStatus.REJECTED)
        self.assertEqual(self.pending.rejection_reason, reason)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.director,
                action=AuditLogEntry.Action.DIRECTOR_DECISION,
                old_value=UserAccount.AccountStatus.PENDING,
                new_value=UserAccount.AccountStatus.REJECTED,
                reason=reason,
            ).exists()
        )
