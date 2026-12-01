"""Unit tests for the VPA user-class application (IF-001, TC-002)."""

from datetime import timedelta
from unittest.mock import patch

from django.core.cache import cache
from django.http import HttpResponse
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from core.auth import ACCESS_DENIED_MESSAGE, hash_passcode
from core.models import AuditLogEntry, UserAccount
from vpa.services import VPA_COOLDOWN_SECONDS, VPA_PASSCODE_LENGTH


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
