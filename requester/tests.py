"""Unit tests for the Requester user-class application (IF-003)."""

from django.test import TestCase, override_settings
from django.urls import reverse

from core.auth import ACCESS_DENIED_MESSAGE, hash_passcode
from core.models import AuditLogEntry, Office, UserAccount
from requester.services import get_requester_office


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
