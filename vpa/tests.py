"""Unit tests for the VPA administrative interface (IF-011, SRS v3.1 baseline)."""

from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse

from core.auth import hash_passcode
from core.models import Unit, UserAccount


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
