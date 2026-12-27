"""Unit tests for the Unit Operations Interface (IF-013, SRS v3.1 baseline)."""

from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse

from core.auth import hash_passcode
from core.models import Unit, UserAccount


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UnitBaselineTests(TestCase):
    """Verify Unit v3.1 baseline login and dashboard render cleanly."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Unit#2026!Pass"
        self.staff = UserAccount.objects.create(
            login_id="UNIT-001",
            given_name="Ramon",
            family_name="Dela Cruz",
            passcode_hash=hash_passcode(self.passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS intake form.",
            supervisor=self.staff,
        )
        self.staff.unit = self.unit
        self.staff.save(update_fields=["unit"])

    def tearDown(self) -> None:
        cache.clear()

    def test_unit_login_and_dashboard_smoke(self) -> None:
        resp = self.client.post(
            reverse("unit:login"),
            data={"login_id": self.staff.login_id, "passcode": self.passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], reverse("unit:dashboard"))
        dash = self.client.get(reverse("unit:dashboard"), secure=True)
        self.assertEqual(dash.status_code, 200)
        self.assertIn("IF-013", dash.content.decode("utf-8"))
