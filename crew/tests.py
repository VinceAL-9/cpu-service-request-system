"""Unit tests for the Crew user-class application (authorization, unit isolation, pagination)."""

from datetime import date
from decimal import Decimal
from unittest.mock import patch

from django.core import signing
from django.test import TestCase, override_settings
from django.urls import reverse

from core.auth import ACCESS_DENIED_MESSAGE, hash_passcode
from core.models import (
    AuditLogEntry,
    Building,
    CrewMember,
    Office,
    PlumbingArea,
    ServiceRequest,
    Task,
    Unit,
    UserAccount,
)
from crew.services import (
    CrewAccessDeniedError,
    CrewNotFoundError,
    get_crew_member_for_actor,
    list_crew_for_actor,
)


@override_settings(
    SESSION_COOKIE_SECURE=True,
    CSRF_COOKIE_SECURE=True,
    FMS_DISPLAY_SIGNING_KEY="test-only-fms-display-signing-key",
)
class CrewApplicationTests(TestCase):
    """Verify Crew routes, unit-level object authorization, filtering, and pagination."""

    def setUp(self) -> None:
        self.passcode = "CrewPass#2026"
        passcode_hash = hash_passcode(self.passcode)

        self.vpa = UserAccount.objects.create(
            login_id="vpa_crew_01",
            full_name="Dr. Josefa Cruz",
            passcode_hash=passcode_hash,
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
        resp = self.client.post(
            self.login_url,
            data={"login_id": login_id, "passcode": self.passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def test_unauthenticated_and_requester_access_to_crew_routes_are_blocked(self) -> None:
        self.assertEqual(self.crew_dashboard_url, "/crew/")
        detail_url = reverse("crew:detail", kwargs={"crew_id": self.crew_a1.crew_id})
        display_link_url = reverse("crew:create_task_display_link")

        for url in (self.crew_dashboard_url, detail_url):
            anon = self.client.get(url, secure=True)
            self.assertEqual(anon.status_code, 302)
            self.assertEqual(anon["Location"], self.login_url)

        anon_link = self.client.post(display_link_url, secure=True)
        self.assertEqual(anon_link.status_code, 302)
        self.assertEqual(anon_link["Location"], self.login_url)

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
        forbidden_link = self.client.post(display_link_url, secure=True)
        self.assertEqual(forbidden_link.status_code, 403)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.DENIED_ACCESS,
                user=self.requester,
                new_value=display_link_url,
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

    def test_unit_staff_can_create_public_task_display_scoped_to_their_unit(self) -> None:
        office = Office.objects.create(name="Crew Display Office")
        building = Building.objects.create(name="Crew Display Building")
        unit_a_request = ServiceRequest.objects.create(
            request_number="SR-2026-91001",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Unit A task for the public display.",
            room_number="101",
            requester=self.requester,
            office=office,
            building=building,
            unit=self.unit_a,
        )
        unit_b_request = ServiceRequest.objects.create(
            request_number="SR-2026-91002",
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Unit B task must stay private.",
            room_number="202",
            requester=self.requester,
            office=office,
            building=building,
            unit=self.unit_b,
        )
        Task.objects.create(
            description="Repair Unit A sink",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=4,
            estimated_total_cost=Decimal("800.00"),
            planned_start=date(2026, 12, 3),
            planned_end=date(2026, 12, 3),
            request=unit_a_request,
        )
        Task.objects.create(
            description="Repair Unit B door",
            urgency=Task.Urgency.NOT_URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=2,
            estimated_total_cost=Decimal("600.00"),
            planned_start=date(2026, 12, 4),
            planned_end=date(2026, 12, 4),
            request=unit_b_request,
        )

        self._login(self.unit_a_staff.login_id)
        launch_url = reverse("crew:create_task_display_link")
        launch_response = self.client.post(launch_url, secure=True)
        self.assertEqual(launch_response.status_code, 302)
        first_display_url = launch_response["Location"]
        token = first_display_url.rstrip("/").rsplit("/", 1)[-1]

        display_response = self.client.get(first_display_url, secure=True)
        self.assertEqual(display_response.status_code, 200)
        self.assertIn("Unit A", display_response.content.decode("utf-8"))
        self.assertIn("no-store", display_response.headers.get("Cache-Control", ""))
        self.assertEqual(display_response["Referrer-Policy"], "no-referrer")

        data_url = reverse("crew:task_display_data", kwargs={"token": token})
        data_response = self.client.get(data_url, secure=True)
        self.assertEqual(data_response.status_code, 200)
        self.assertEqual(data_response["Content-Type"], "application/json")
        payload = data_response.json()
        self.assertEqual(len(payload["tasks"]), 1)
        self.assertEqual(payload["tasks"][0]["description"], "Repair Unit A sink")
        self.assertNotIn("requester", payload["tasks"][0])

        next_display_response = self.client.post(launch_url, secure=True)
        self.assertEqual(next_display_response.status_code, 302)
        self.assertEqual(self.client.get(first_display_url, secure=True).status_code, 200)
        self.assertEqual(self.client.get(next_display_response["Location"], secure=True).status_code, 200)

    def test_public_task_display_rejects_unknown_tokens(self) -> None:
        display_url = reverse("crew:task_display", kwargs={"token": "not-a-valid-display-key"})
        response = self.client.get(display_url, secure=True)
        self.assertEqual(response.status_code, 404)

    def test_public_task_display_accepts_permanent_signed_links(self) -> None:
        with patch("django.core.signing.time.time", return_value=1):
            token = signing.dumps(
                {"unit_id": self.unit_a.unit_id},
                key="test-only-fms-display-signing-key",
                salt="crew.task-display",
                compress=True,
            )

        display_url = reverse("crew:task_display", kwargs={"token": token})
        response = self.client.get(display_url, secure=True)
        self.assertEqual(response.status_code, 200)
