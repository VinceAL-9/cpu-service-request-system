"""Unit tests for the Crew user-class application (authorization, unit isolation, pagination)."""

from django.test import TestCase, override_settings
from django.urls import reverse

from core.auth import ACCESS_DENIED_MESSAGE, hash_passcode
from core.models import AuditLogEntry, CrewMember, PlumbingArea, Unit, UserAccount
from crew.services import (
    CrewAccessDeniedError,
    CrewNotFoundError,
    get_crew_member_for_actor,
    list_crew_for_actor,
)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class CrewApplicationTests(TestCase):
    """Verify Crew routes, unit-level object authorization, filtering, and pagination."""

    def setUp(self) -> None:
        self.passcode = "CrewPass#2026!!"
        self.vpa_passcode = "Vpa#2026!CrewTest200"
        passcode_hash = hash_passcode(self.passcode)
        vpa_passcode_hash = hash_passcode(self.vpa_passcode)

        self.vpa = UserAccount.objects.create(
            login_id="vpa_crew_01",
            full_name="Dr. Josefa Cruz",
            passcode_hash=vpa_passcode_hash,
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_a_staff = UserAccount.objects.create(
            login_id="unit_a_01",
            full_name="Mario Reyes",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_b_staff = UserAccount.objects.create(
            login_id="unit_b_01",
            full_name="Nora Santos",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unassigned_staff = UserAccount.objects.create(
            login_id="unit_none_01",
            full_name="Oscar Flores",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.requester = UserAccount.objects.create(
            login_id="req_crew_01",
            full_name="Paula Garcia",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )

        self.unit_a = Unit.objects.create(
            name="Plumbing Unit",
            request_form_details="Plumbing intake.",
            supervisor=self.unit_a_staff,
        )
        self.unit_b = Unit.objects.create(
            name="Carpentry Unit",
            request_form_details="Carpentry intake.",
            supervisor=self.unit_b_staff,
        )
        self.unit_a_staff.unit = self.unit_a
        self.unit_a_staff.save(update_fields=["unit"])
        self.unit_b_staff.unit = self.unit_b
        self.unit_b_staff.save(update_fields=["unit"])

        self.crew_a1 = CrewMember.objects.create(
            full_name="Arturo Mendoza",
            trade=CrewMember.Trade.PLUMBING,
            maintenance_level=3,
            plumbing_area=PlumbingArea.A,
            status=CrewMember.Status.AVAILABLE,
            unit=self.unit_a,
        )
        self.crew_a2 = CrewMember.objects.create(
            full_name="Bruno Navarro",
            trade=CrewMember.Trade.GENERAL,
            maintenance_level=2,
            status=CrewMember.Status.OCCUPIED,
            unit=self.unit_a,
        )
        self.crew_b1 = CrewMember.objects.create(
            full_name="Cesar Villanueva",
            trade=CrewMember.Trade.CARPENTRY,
            maintenance_level=4,
            status=CrewMember.Status.AVAILABLE,
            unit=self.unit_b,
        )

        self.login_url = reverse("core:login")
        self.logout_url = reverse("core:logout")
        self.crew_dashboard_url = reverse("crew:dashboard")

    def _login(self, login_id: str) -> None:
        self.client.post(self.logout_url, secure=True)
        passcode = self.vpa_passcode if login_id == self.vpa.login_id else self.passcode
        resp = self.client.post(
            self.login_url,
            data={"login_id": login_id, "passcode": passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def test_unauthenticated_and_requester_access_to_crew_routes_are_blocked(self) -> None:
        self.assertEqual(self.crew_dashboard_url, "/crew/")
        detail_url = reverse("crew:detail", kwargs={"crew_id": self.crew_a1.crew_id})

        for url in (self.crew_dashboard_url, detail_url):
            anon = self.client.get(url, secure=True)
            self.assertEqual(anon.status_code, 302)
            self.assertEqual(anon["Location"], self.login_url)

        self._login(self.requester.login_id)
        for url in (self.crew_dashboard_url, detail_url):
            forbidden = self.client.get(url, secure=True)
            self.assertEqual(forbidden.status_code, 403)
            self.assertEqual(forbidden.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
            self.assertTrue(
                AuditLogEntry.objects.filter(
                    action=AuditLogEntry.Action.DENIED_ACCESS,
                    user=self.requester,
                    new_value=url,
                ).exists()
            )

    def test_unit_staff_sees_only_own_unit_crew_and_cannot_access_other_unit_crew(self) -> None:
        self._login(self.unit_a_staff.login_id)

        roster_resp = self.client.get(self.crew_dashboard_url, secure=True)
        self.assertEqual(roster_resp.status_code, 200)
        self.assertIn("no-store", roster_resp.headers.get("Cache-Control", ""))
        body = roster_resp.content.decode("utf-8")
        self.assertIn(self.crew_a1.full_name, body)
        self.assertIn(self.crew_a2.full_name, body)
        self.assertNotIn(self.crew_b1.full_name, body)

        own_detail_url = reverse("crew:detail", kwargs={"crew_id": self.crew_a1.crew_id})
        own_detail = self.client.get(own_detail_url, secure=True)
        self.assertEqual(own_detail.status_code, 200)
        self.assertIn(self.crew_a1.full_name, own_detail.content.decode("utf-8"))

        # Object-level authorization prevents cross-unit IDOR access and writes an audit record
        other_detail_url = reverse("crew:detail", kwargs={"crew_id": self.crew_b1.crew_id})
        cross_unit = self.client.get(other_detail_url, secure=True)
        self.assertEqual(cross_unit.status_code, 403)
        self.assertEqual(cross_unit.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.DENIED_ACCESS,
                user=self.unit_a_staff,
                new_value=other_detail_url,
            ).exists()
        )

    def test_vpa_has_cross_unit_oversight_with_filtering_and_bounded_pagination(self) -> None:
        self._login(self.vpa.login_id)

        all_resp = self.client.get(self.crew_dashboard_url, secure=True)
        self.assertEqual(all_resp.status_code, 200)
        all_body = all_resp.content.decode("utf-8")
        self.assertIn("Total: 3", all_body)
        self.assertIn(self.crew_a1.full_name, all_body)
        self.assertIn(self.crew_b1.full_name, all_body)

        filtered = self.client.get(
            f"{self.crew_dashboard_url}?status=Available&trade=Plumbing&limit=1&offset=0",
            secure=True,
        )
        self.assertEqual(filtered.status_code, 200)
        filtered_body = filtered.content.decode("utf-8")
        self.assertIn("Total: 1", filtered_body)
        self.assertIn(self.crew_a1.full_name, filtered_body)
        self.assertNotIn(self.crew_a2.full_name, filtered_body)
        self.assertNotIn(self.crew_b1.full_name, filtered_body)

        # Invalid filters and out-of-bounds pagination return 400
        self.assertEqual(
            self.client.get(f"{self.crew_dashboard_url}?status=Invalid", secure=True).status_code,
            400,
        )
        self.assertEqual(
            self.client.get(f"{self.crew_dashboard_url}?limit=999", secure=True).status_code,
            400,
        )
        self.assertEqual(
            self.client.get(f"{self.crew_dashboard_url}?offset=-1", secure=True).status_code,
            400,
        )

        # Non-existent crew_id returns 404
        missing_url = reverse("crew:detail", kwargs={"crew_id": 999999})
        self.assertEqual(self.client.get(missing_url, secure=True).status_code, 404)

    def test_crew_services_enforce_role_and_bounds(self) -> None:
        empty_page = list_crew_for_actor(self.unassigned_staff)
        self.assertEqual(empty_page.total, 0)
        self.assertEqual(empty_page.items, ())

        with self.assertRaises(CrewAccessDeniedError):
            list_crew_for_actor(self.requester)

        with self.assertRaises(CrewAccessDeniedError):
            get_crew_member_for_actor(self.unit_a_staff, self.crew_b1.crew_id)

        with self.assertRaises(CrewNotFoundError):
            get_crew_member_for_actor(self.vpa, 999999)

        with self.assertRaises(ValueError):
            list_crew_for_actor(self.vpa, limit=0)
