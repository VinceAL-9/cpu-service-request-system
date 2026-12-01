"""Unit tests for the Unit user-class application (IF-002)."""

from django.test import TestCase, override_settings
from django.urls import reverse

from core.auth import ACCESS_DENIED_MESSAGE, hash_passcode
from core.models import AuditLogEntry, Unit, UserAccount
from unit.services import get_assigned_unit


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitApplicationTests(TestCase):
    """Verify Unit routes, role isolation, and unit-scoping services."""

    def setUp(self) -> None:
        self.passcode = "UnitPass#2026"
        passcode_hash = hash_passcode(self.passcode)

        self.unit_staff = UserAccount.objects.create(
            login_id="unit_app_01",
            full_name="Roberto Lim",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Electrical Maintenance Unit",
            request_form_details="Electrical servicing intake form.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="req_unit_test",
            full_name="Liza Tan",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.login_url = reverse("core:login")
        self.unit_dashboard_url = reverse("unit:dashboard")

    def test_unit_dashboard_renders_if002_for_unit_staff_only(self) -> None:
        self.assertEqual(self.unit_dashboard_url, "/unit/")

        anon_resp = self.client.get(self.unit_dashboard_url, secure=True)
        self.assertEqual(anon_resp.status_code, 302)
        self.assertEqual(anon_resp["Location"], self.login_url)

        self.client.post(
            self.login_url,
            data={"login_id": self.unit_staff.login_id, "passcode": self.passcode},
            secure=True,
        )
        resp = self.client.get(self.unit_dashboard_url, secure=True)
        self.assertEqual(resp.status_code, 200)
        body = resp.content.decode("utf-8")
        self.assertIn("IF-002", body)
        self.assertNotIn("IF-001", body)
        self.assertNotIn("IF-003", body)

    def test_cross_role_access_to_unit_dashboard_is_denied_and_audited(self) -> None:
        self.client.post(
            self.login_url,
            data={"login_id": self.requester.login_id, "passcode": self.passcode},
            secure=True,
        )
        resp = self.client.get(self.unit_dashboard_url, secure=True)
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.DENIED_ACCESS,
                user=self.requester,
                new_value=self.unit_dashboard_url,
            ).exists()
        )

    def test_get_assigned_unit_enforces_unit_staff_role(self) -> None:
        self.assertEqual(get_assigned_unit(self.unit_staff), self.unit)
        with self.assertRaises(PermissionError):
            get_assigned_unit(self.requester)
