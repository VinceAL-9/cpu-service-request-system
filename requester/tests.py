"""Unit tests for the Requester Portal (IF-012, SRS v3.1)."""

from unittest.mock import patch

from django.core.cache import cache
from django.db import DatabaseError
from django.test import TestCase, override_settings
from django.urls import reverse

from core.approvals import list_pending_requester_registrations
from core.auth import hash_passcode
from core.models import AuditLogEntry, Office, UserAccount


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RequesterBaselineTests(TestCase):
    """Verify Requester v3.1 baseline login and dashboard render cleanly."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Computer Studies")
        self.passcode = "Req#2026!Pass"
        self.requester = UserAccount.objects.create(
            login_id="REQ-001",
            given_name="Liza",
            family_name="Mendoza",
            passcode_hash=hash_passcode(self.passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_requester_login_and_dashboard_smoke(self) -> None:
        resp = self.client.post(
            reverse("requester:login"),
            data={"login_id": self.requester.login_id, "passcode": self.passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], reverse("requester:dashboard"))
        dash = self.client.get(reverse("requester:dashboard"), secure=True)
        self.assertEqual(dash.status_code, 200)
        self.assertIn("IF-012", dash.content.decode("utf-8"))


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RequesterRegistrationTC190Tests(TestCase):
    """TC-190 / FR-055: Requester self-registration with Employee ID, split names, dynamic passcode, and RA 10173 consent."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Engineering")

    def tearDown(self) -> None:
        cache.clear()

    def test_valid_registration_creates_pending_hashed_account_with_consent(self) -> None:
        raw_passcode = "Dean#2026!Ok"
        get_resp = self.client.get(reverse("requester:register"), secure=True)
        self.assertEqual(get_resp.status_code, 200)
        get_html = get_resp.content.decode("utf-8")
        self.assertIn("Employee ID", get_html)
        self.assertIn("Given name", get_html)
        self.assertIn("Family name", get_html)
        self.assertNotIn("Exactly 15 characters", get_html)

        resp = self.client.post(
            reverse("requester:register"),
            data={
                "login_id": "2026-00101",
                "given_name": "Clara",
                "family_name": "Bautista",
                "passcode": raw_passcode,
                "affiliation": "Faculty",
                "office": self.office.office_id,
                "privacy_consent": "on",
            },
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        acct = UserAccount.objects.get(login_id="2026-00101")
        self.assertEqual(acct.given_name, "Clara")
        self.assertEqual(acct.family_name, "Bautista")
        self.assertEqual(acct.account_status, UserAccount.AccountStatus.PENDING)
        self.assertIsNotNone(acct.privacy_consent_at)
        self.assertNotEqual(acct.passcode_hash, raw_passcode)
        self.assertNotIn(raw_passcode, acct.passcode_hash)

    def test_invalid_inputs_student_and_duplicate_employee_id_are_denied(self) -> None:
        # Non-compliant passcode + digits in name + unchecked consent -> 400 with aria-invalid
        bad = self.client.post(
            reverse("requester:register"),
            data={
                "login_id": "2026-00102",
                "given_name": "Ana 123",
                "family_name": "",
                "passcode": "short",
                "affiliation": "Faculty",
                "office": "",
                "privacy_consent": "",
            },
            secure=True,
        )
        self.assertEqual(bad.status_code, 400)
        html = bad.content.decode("utf-8")
        self.assertIn('aria-invalid="true"', html)
        self.assertIn('aria-describedby="passcode_error"', html)
        self.assertIn('aria-describedby="privacy_consent_error"', html)
        self.assertFalse(UserAccount.objects.filter(login_id="2026-00102").exists())

        # Student affiliation -> 403
        student = self.client.post(
            reverse("requester:register"),
            data={
                "login_id": "2026-00103",
                "given_name": "Ben",
                "family_name": "Lim",
                "passcode": "Valid#2026!",
                "affiliation": "Undergraduate Student",
                "office": self.office.office_id,
                "privacy_consent": "on",
            },
            secure=True,
        )
        self.assertEqual(student.status_code, 403)
        self.assertFalse(UserAccount.objects.filter(login_id="2026-00103").exists())

        # Duplicate Employee ID (case-insensitive) -> 409
        UserAccount.objects.create(
            login_id="2026-DUP",
            given_name="Maria",
            family_name="Reyes",
            passcode_hash=hash_passcode("Valid#2026!"),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        dup = self.client.post(
            reverse("requester:register"),
            data={
                "login_id": "2026-dup",
                "given_name": "Mario",
                "family_name": "Reyes",
                "passcode": "Valid#2026!",
                "affiliation": "Faculty",
                "office": self.office.office_id,
                "privacy_consent": "on",
            },
            secure=True,
        )
        self.assertEqual(dup.status_code, 409)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RequesterApprovalQueueTC191Tests(TestCase):
    """TC-191 / FR-056: Newly registered PENDING requester queued to shared IF-011 approval list."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Science")
        self.admin_pass = "Admin#2026!Q"
        hashed = hash_passcode(self.admin_pass)
        self.vpa = UserAccount.objects.create(
            login_id="QVPA-01",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hashed,
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.director = UserAccount.objects.create(
            login_id="QDIR-01",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_pending_requester_appears_in_both_vpa_and_director_queues(self) -> None:
        resp = self.client.post(
            reverse("requester:register"),
            data={
                "login_id": "QREQ-001",
                "given_name": "Liza",
                "family_name": "Cruz",
                "passcode": "Queue#2026!",
                "affiliation": "Department Head",
                "office": self.office.office_id,
                "privacy_consent": "on",
            },
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        acct = UserAccount.objects.get(login_id="QREQ-001")
        self.assertTrue(list_pending_requester_registrations().filter(user_id=acct.user_id).exists())
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=acct,
                action=AuditLogEntry.Action.STATUS_CHANGE,
                new_value=UserAccount.AccountStatus.PENDING,
            ).exists()
        )

        # Visible to VPA
        self.client.post(
            reverse("core:login"),
            data={"login_id": self.vpa.login_id, "passcode": self.admin_pass},
            secure=True,
        )
        self.assertIn("QREQ-001", self.client.get(reverse("vpa:approvals"), secure=True).content.decode("utf-8"))

        # Visible to Unit Director
        self.client.logout()
        self.client.post(
            reverse("core:login"),
            data={"login_id": self.director.login_id, "passcode": self.admin_pass},
            secure=True,
        )
        self.assertIn("QREQ-001", self.client.get(reverse("director:approvals"), secure=True).content.decode("utf-8"))

    def test_queue_database_error_surfaces_exact_message_and_keeps_pending(self) -> None:
        with patch(
            "requester.services.enqueue_pending_requester_for_vpa_approval",
            side_effect=DatabaseError("queue fail"),
        ):
            resp = self.client.post(
                reverse("requester:register"),
                data={
                    "login_id": "QREQ-FAIL",
                    "given_name": "Noel",
                    "family_name": "Tan",
                    "passcode": "Queue#2026!",
                    "affiliation": "Faculty",
                    "office": self.office.office_id,
                    "privacy_consent": "on",
                },
                secure=True,
            )
        self.assertEqual(resp.status_code, 500)
        self.assertIn("Registration not submitted. Try again.", resp.content.decode("utf-8"))
        acct = UserAccount.objects.get(login_id="QREQ-FAIL")
        self.assertEqual(acct.account_status, UserAccount.AccountStatus.PENDING)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RequesterLoginTC192Tests(TestCase):
    """TC-192 / FR-057: Active requester login, session rotation, pending/rejected denial, and cooldown."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Law")
        self.passcode = "Req#192!Pass"
        hashed = hash_passcode(self.passcode)
        self.active = UserAccount.objects.create(
            login_id="LREQ-ACT",
            given_name="Rosa",
            family_name="Tan",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.pending = UserAccount.objects.create(
            login_id="LREQ-PND",
            given_name="Paul",
            family_name="Go",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
            office=self.office,
        )
        self.rejected = UserAccount.objects.create(
            login_id="LREQ-REJ",
            given_name="Mia",
            family_name="Lee",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.REJECTED,
            rejection_reason="Not employed",
            is_active=True,
            office=self.office,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_active_requester_logs_in_and_rotates_session_on_both_portals(self) -> None:
        for url_name in ("requester:login", "core:login"):
            with self.subTest(portal=url_name):
                self.client.logout()
                self.client.get(reverse(url_name), secure=True)
                before_key = self.client.session.session_key
                resp = self.client.post(
                    reverse(url_name),
                    data={"login_id": self.active.login_id, "passcode": self.passcode},
                    secure=True,
                )
                self.assertEqual(resp.status_code, 302)
                self.assertEqual(resp["Location"], reverse("requester:dashboard"))
                self.assertNotEqual(self.client.session.session_key, before_key)

    def test_pending_rejected_and_wrong_passcode_denied_audited_and_cooled_down(self) -> None:
        for account in (self.pending, self.rejected):
            with self.subTest(status=account.account_status):
                resp = self.client.post(
                    reverse("requester:login"),
                    data={"login_id": account.login_id, "passcode": self.passcode},
                    secure=True,
                )
                self.assertEqual(resp.status_code, 401)
                self.assertTrue(
                    AuditLogEntry.objects.filter(
                        user=account,
                        action=AuditLogEntry.Action.DENIED_ACCESS,
                    ).exists()
                )
                blocked = self.client.post(
                    reverse("requester:login"),
                    data={"login_id": account.login_id, "passcode": self.passcode},
                    secure=True,
                )
                self.assertEqual(blocked.status_code, 429)

        # Wrong passcode triggers 401 + cooldown
        wrong = self.client.post(
            reverse("requester:login"),
            data={"login_id": self.active.login_id, "passcode": "Wrong#Pass1"},
            secure=True,
        )
        self.assertEqual(wrong.status_code, 401)
        self.assertEqual(wrong.get("Retry-After"), "5")
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.active,
                action=AuditLogEntry.Action.DENIED_ACCESS,
            ).exists()
        )
        self.assertEqual(
            self.client.post(
                reverse("requester:login"),
                data={"login_id": self.active.login_id, "passcode": self.passcode},
                secure=True,
            ).status_code,
            429,
        )
