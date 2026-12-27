"""Unit tests for the Requester Portal (IF-012, SRS v3.1 baseline)."""

from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse

from core.auth import hash_passcode
from core.models import Office, UserAccount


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
