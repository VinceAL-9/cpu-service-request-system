"""Unit tests for the Crew user-class application (authorization, unit isolation, pagination)."""

from datetime import date
from decimal import Decimal
from unittest.mock import patch

from django.core import signing
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from core.auth import ACCESS_DENIED_MESSAGE, SESSION_USER_ID_KEY, hash_passcode
from core.models import (
    AuditLogEntry,
    Building,
    CrewMember,
    Office,
    PlumbingArea,
    ServiceRequest,
    Task,
    TaskAssignment,
    Unit,
    UserAccount,
)
from crew.services import (
    CrewAccessDeniedError,
    CrewNotFoundError,
    get_crew_member_for_actor,
    list_crew_for_actor,
    list_task_display_payload,
)

DISPLAY_WORKDAY = date(2026, 12, 3)  # Thursday
DISPLAY_SATURDAY = date(2026, 12, 5)


@override_settings(
    SESSION_COOKIE_SECURE=True,
    CSRF_COOKIE_SECURE=True,
    FMS_DISPLAY_SIGNING_KEY="test-only-fms-display-signing-key",
)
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
        unit_a_task = Task.objects.create(
            description="Repair Unit A sink",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=4,
            estimated_total_cost=Decimal("800.00"),
            planned_start=date(2026, 12, 3),
            planned_end=date(2026, 12, 3),
            request=unit_a_request,
        )
        unit_b_task = Task.objects.create(
            description="Repair Unit B door",
            urgency=Task.Urgency.NOT_URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=2,
            estimated_total_cost=Decimal("600.00"),
            planned_start=date(2026, 12, 4),
            planned_end=date(2026, 12, 4),
            request=unit_b_request,
        )
        TaskAssignment.objects.create(task=unit_a_task, crew=self.crew_a1)
        TaskAssignment.objects.create(task=unit_b_task, crew=self.crew_b1)

        today_patch = patch("django.utils.timezone.localdate", return_value=DISPLAY_WORKDAY)
        today_patch.start()
        self.addCleanup(today_patch.stop)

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

    def _display_token(self, unit: Unit) -> str:
        return signing.dumps(
            {"unit_id": unit.unit_id},
            key="test-only-fms-display-signing-key",
            salt="crew.task-display",
            compress=True,
        )

    def _display_task(
        self,
        unit: Unit,
        number: str,
        description: str,
        *,
        start: date = DISPLAY_WORKDAY,
        end: date = DISPLAY_WORKDAY,
        status: str = Task.Status.PENDING,
        priority: int = 2,
    ) -> Task:
        office, _ = Office.objects.get_or_create(name="Crew Display Office")
        building, _ = Building.objects.get_or_create(name="Crew Display Building")
        request = ServiceRequest.objects.create(
            request_number=number,
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details=f"{description} request.",
            room_number="101",
            requester=self.requester,
            office=office,
            building=building,
            unit=unit,
        )
        return Task.objects.create(
            description=description,
            urgency=Task.Urgency.NOT_URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=priority,
            estimated_total_cost=Decimal("500.00"),
            planned_start=start,
            planned_end=end,
            status=status,
            request=request,
        )

    def _seed_tc039_tasks(self) -> None:
        self.crew_a3 = CrewMember.objects.create(
            full_name="Alma Bautista",
            trade=CrewMember.Trade.GENERAL,
            maintenance_level=1,
            unit=self.unit_a,
        )
        # Listed: Pending, today within dates, two active crew plus one released.
        listed_pending = self._display_task(
            self.unit_a, "SR-2026-93001", "Fix lobby faucet",
            start=date(2026, 12, 1), end=date(2026, 12, 3), priority=2,
        )
        TaskAssignment.objects.create(task=listed_pending, crew=self.crew_a2)
        TaskAssignment.objects.create(task=listed_pending, crew=self.crew_a3)
        TaskAssignment.objects.create(
            task=listed_pending, crew=self.crew_a1, released_at=timezone.now(), release_reason="Reassigned",
        )
        # Listed: In Progress, higher priority, starts today.
        listed_in_progress = self._display_task(
            self.unit_a, "SR-2026-93002", "Replace hallway pipe",
            status=Task.Status.IN_PROGRESS, priority=4,
            start=DISPLAY_WORKDAY, end=date(2026, 12, 9),
        )
        TaskAssignment.objects.create(task=listed_in_progress, crew=self.crew_a1)

        # Excluded: only assignment released.
        released_only = self._display_task(self.unit_a, "SR-2026-93003", "Released crew task")
        TaskAssignment.objects.create(
            task=released_only, crew=self.crew_a1, released_at=timezone.now(), release_reason="Sick leave",
        )
        # Excluded: no assignment at all.
        self._display_task(self.unit_a, "SR-2026-93004", "Unassigned task")
        # Excluded: planned dates do not include today.
        future = self._display_task(
            self.unit_a, "SR-2026-93005", "Future task", start=date(2026, 12, 4), end=date(2026, 12, 8),
        )
        TaskAssignment.objects.create(task=future, crew=self.crew_a1)
        past = self._display_task(
            self.unit_a, "SR-2026-93006", "Past task", start=date(2026, 11, 30), end=date(2026, 12, 2),
        )
        TaskAssignment.objects.create(task=past, crew=self.crew_a1)
        # Excluded: status not Pending or In Progress.
        finished = self._display_task(
            self.unit_a, "SR-2026-93007", "Finished task", status=Task.Status.FINISHED,
        )
        TaskAssignment.objects.create(task=finished, crew=self.crew_a1)
        # Excluded: another unit's task.
        other_unit = self._display_task(self.unit_b, "SR-2026-93008", "Other unit task")
        TaskAssignment.objects.create(task=other_unit, crew=self.crew_b1)

    def test_tc039_display_lists_only_todays_actively_assigned_open_tasks_with_crew(self) -> None:
        self._seed_tc039_tasks()

        tasks = list_task_display_payload(self.unit_a.unit_id, today=DISPLAY_WORKDAY)

        self.assertEqual(
            [task["description"] for task in tasks],
            ["Replace hallway pipe", "Fix lobby faucet"],
        )
        self.assertEqual(tasks[0]["crew_names"], ["Arturo Mendoza"])
        self.assertEqual(tasks[1]["crew_names"], ["Alma Bautista", "Bruno Navarro"])
        self.assertEqual({task["status"] for task in tasks}, {"Pending", "In Progress"})

    def test_tc039_display_returns_no_tasks_on_weekends(self) -> None:
        self._seed_tc039_tasks()
        weekend_task = self._display_task(
            self.unit_a, "SR-2026-93009", "Weekend task", start=DISPLAY_SATURDAY, end=DISPLAY_SATURDAY,
        )
        TaskAssignment.objects.create(task=weekend_task, crew=self.crew_a1)

        self.assertEqual(list_task_display_payload(self.unit_a.unit_id, today=DISPLAY_SATURDAY), [])
        self.assertEqual(list_task_display_payload(self.unit_a.unit_id, today=date(2026, 12, 6)), [])

        token = self._display_token(self.unit_a)
        with patch("django.utils.timezone.localdate", return_value=DISPLAY_SATURDAY):
            page = self.client.get(reverse("crew:task_display", kwargs={"token": token}), secure=True)
            data = self.client.get(reverse("crew:task_display_data", kwargs={"token": token}), secure=True)

        self.assertEqual(page.status_code, 200)
        self.assertContains(page, "The task display lists tasks on working days only.")
        self.assertNotContains(page, "Weekend task")
        self.assertEqual(data.json()["tasks"], [])
        self.assertIs(data.json()["working_day"], False)

    def test_tc039_display_and_json_need_no_login_and_include_crew_names(self) -> None:
        self._seed_tc039_tasks()
        token = self._display_token(self.unit_a)

        with patch("django.utils.timezone.localdate", return_value=DISPLAY_WORKDAY):
            page = self.client.get(reverse("crew:task_display", kwargs={"token": token}), secure=True)
            data = self.client.get(reverse("crew:task_display_data", kwargs={"token": token}), secure=True)

        self.assertEqual(page.status_code, 200)
        self.assertContains(page, '<th scope="col">Crew</th>', html=False)
        self.assertContains(page, "Alma Bautista, Bruno Navarro")
        self.assertContains(page, "Replace hallway pipe")
        for excluded in ("Released crew task", "Unassigned task", "Future task", "Past task",
                         "Finished task", "Other unit task"):
            self.assertNotContains(page, excluded)

        self.assertEqual(data.status_code, 200)
        payload = data.json()
        self.assertIs(payload["working_day"], True)
        self.assertEqual(
            [(task["request_number"], task["crew_names"]) for task in payload["tasks"]],
            [
                ("SR-2026-93002", ["Arturo Mendoza"]),
                ("SR-2026-93001", ["Alma Bautista", "Bruno Navarro"]),
            ],
        )

    def test_tc040_display_has_status_filter_crew_search_and_no_match_message(self) -> None:
        self._seed_tc039_tasks()
        token = self._display_token(self.unit_a)

        with patch("django.utils.timezone.localdate", return_value=DISPLAY_WORKDAY):
            response = self.client.get(reverse("crew:task_display", kwargs={"token": token}), secure=True)

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, '<label for="task-status-filter">Status</label>', html=True)
        self.assertContains(
            response,
            '<select id="task-status-filter" name="status">'
            '<option value="">All</option>'
            '<option value="Pending">Pending</option>'
            '<option value="In Progress">In Progress</option>'
            "</select>",
            html=True,
        )
        self.assertContains(response, '<label for="task-crew-search">Crew name</label>', html=True)
        self.assertContains(response, 'id="task-crew-search"')
        self.assertContains(response, 'type="search"')
        self.assertContains(response, ">no matching tasks</p>")

    def test_tc040_filter_controls_need_no_login(self) -> None:
        token = self._display_token(self.unit_a)

        with patch("django.utils.timezone.localdate", return_value=DISPLAY_WORKDAY):
            page = self.client.get(reverse("crew:task_display", kwargs={"token": token}), secure=True)
            data = self.client.get(reverse("crew:task_display_data", kwargs={"token": token}), secure=True)

        self.assertNotIn(SESSION_USER_ID_KEY, self.client.session)
        self.assertEqual(page.status_code, 200)
        self.assertContains(page, 'id="task-filters"')
        self.assertContains(page, 'id="task-status-filter"')
        self.assertEqual(data.status_code, 200)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class CrewAvailabilityDisplayTC029Tests(TestCase):
    """TC-029: Unassigned crew display AVAILABLE by default while preserving manual UNAVAILABLE overrides (FR-029, FR-028, DR-077)."""

    def setUp(self) -> None:
        self.staff_passcode = "UnitStaff#2026!"
        self.unit_staff = UserAccount.objects.create(
            login_id="unit_tc029",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS maintenance form.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])

        self.office = Office.objects.create(name="College of Nursing")
        self.building = Building.objects.create(name="Loreto Hall")
        self.requester = UserAccount.objects.create(
            login_id="req_tc029",
            full_name="Prof. Mario Santos",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )

        self.unassigned_crew = CrewMember.objects.create(
            full_name="Pedro Free",
            trade=CrewMember.Trade.PLUMBING,
            maintenance_level=2,
            status=CrewMember.Status.AVAILABLE,
            unit=self.unit,
        )
        # Even if stored status drifted to OCCUPIED with no active assignment, FR-029 displays AVAILABLE
        self.stale_unassigned_crew = CrewMember.objects.create(
            full_name="Juan Unassigned",
            trade=CrewMember.Trade.CARPENTRY,
            maintenance_level=3,
            status=CrewMember.Status.OCCUPIED,
            unit=self.unit,
        )
        # Manually marked UNAVAILABLE remains UNAVAILABLE even when unassigned
        self.unavailable_crew = CrewMember.objects.create(
            full_name="Mario OnLeave",
            trade=CrewMember.Trade.GENERAL,
            maintenance_level=1,
            status=CrewMember.Status.UNAVAILABLE,
            unit=self.unit,
        )
        self.assigned_crew = CrewMember.objects.create(
            full_name="Carlos Busy",
            trade=CrewMember.Trade.PLUMBING,
            maintenance_level=4,
            status=CrewMember.Status.OCCUPIED,
            unit=self.unit,
        )

        self.service_request = ServiceRequest.objects.create(
            request_number="SR-2026-02901",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Repair main bathroom pipe leak.",
            room_number="101",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.active_task = Task.objects.create(
            description="Main pipe leak repair",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("1500.00"),
            planned_start=date(2026, 12, 14),
            planned_end=date(2026, 12, 15),
            status=Task.Status.IN_PROGRESS,
            request=self.service_request,
        )
        self.active_assignment = TaskAssignment.objects.create(
            task=self.active_task,
            crew=self.assigned_crew,
        )

        self.login_url = reverse("core:login")
        self.roster_url = reverse("crew:dashboard")

    def _login_unit_staff(self) -> None:
        resp = self.client.post(
            self.login_url,
            data={"login_id": self.unit_staff.login_id, "passcode": self.staff_passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def test_tc029_unassigned_crew_display_available_and_manual_unavailable_retained(self) -> None:
        self._login_unit_staff()

        # Filter by Available: includes both unassigned crew, excludes occupied and manual unavailable
        avail_resp = self.client.get(f"{self.roster_url}?status=Available", secure=True)
        self.assertEqual(avail_resp.status_code, 200)
        avail_body = avail_resp.content.decode("utf-8")
        self.assertIn("Pedro Free", avail_body)
        self.assertIn("Juan Unassigned", avail_body)
        self.assertNotIn("Mario OnLeave", avail_body)
        self.assertNotIn("Carlos Busy", avail_body)

        # Filter by Unavailable: retains manual UNAVAILABLE override for unassigned crew
        unavail_resp = self.client.get(f"{self.roster_url}?status=Unavailable", secure=True)
        self.assertEqual(unavail_resp.status_code, 200)
        unavail_body = unavail_resp.content.decode("utf-8")
        self.assertIn("Mario OnLeave", unavail_body)
        self.assertIn("Unavailable", unavail_body)
        self.assertNotIn("Pedro Free", unavail_body)
        self.assertNotIn("Juan Unassigned", unavail_body)

        # Filter by Occupied: only crew with an active open task assignment
        occ_resp = self.client.get(f"{self.roster_url}?status=Occupied", secure=True)
        self.assertEqual(occ_resp.status_code, 200)
        occ_body = occ_resp.content.decode("utf-8")
        self.assertIn("Carlos Busy", occ_body)
        self.assertNotIn("Juan Unassigned", occ_body)
        self.assertNotIn("Mario OnLeave", occ_body)

        # Detail views also show effective status
        stale_detail = self.client.get(
            reverse("crew:detail", kwargs={"crew_id": self.stale_unassigned_crew.crew_id}),
            secure=True,
        )
        self.assertContains(stale_detail, ">Available<")

        unavail_detail = self.client.get(
            reverse("crew:detail", kwargs={"crew_id": self.unavailable_crew.crew_id}),
            secure=True,
        )
        self.assertContains(unavail_detail, ">Unavailable<")

    def test_tc029_releasing_or_finishing_task_returns_crew_to_available_unless_unavailable(self) -> None:
        from crew.services import resolve_crew_display_status

        # Pure helper checks
        self.assertEqual(
            resolve_crew_display_status(
                stored_status=CrewMember.Status.OCCUPIED,
                has_active_assignment=False,
            ),
            CrewMember.Status.AVAILABLE,
        )
        self.assertEqual(
            resolve_crew_display_status(
                stored_status=CrewMember.Status.UNAVAILABLE,
                has_active_assignment=False,
            ),
            CrewMember.Status.UNAVAILABLE,
        )
        self.assertEqual(
            resolve_crew_display_status(
                stored_status=CrewMember.Status.AVAILABLE,
                has_active_assignment=True,
            ),
            CrewMember.Status.OCCUPIED,
        )

        # Releasing the assignment returns Carlos Busy to Available
        self.active_assignment.released_at = timezone.now()
        self.active_assignment.save(update_fields=["released_at"])
        member = get_crew_member_for_actor(self.unit_staff, self.assigned_crew.crew_id)
        self.assertEqual(getattr(member, "display_status"), CrewMember.Status.AVAILABLE)

        # Manually marking UNAVAILABLE preserves UNAVAILABLE even when unassigned
        self.assigned_crew.status = CrewMember.Status.UNAVAILABLE
        self.assigned_crew.save(update_fields=["status"])
        member_unavail = get_crew_member_for_actor(self.unit_staff, self.assigned_crew.crew_id)
        self.assertEqual(getattr(member_unavail, "display_status"), CrewMember.Status.UNAVAILABLE)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class CrewUnitScopedCRUDTC038Tests(TestCase):
    """TC-038: Unit-scoped CrewMember CRUD (VPA excluded) and open-task removal guard (UC-11, BR-004, DR-014..DR-018, DR-058, DR-064)."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "UnitStaff#2026!"
        self.vpa_passcode = "Vpa#2026!CrewCrud16!"
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")

        self.unit_a_staff = UserAccount.objects.create(
            login_id="sup_a_tc038",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_b_staff = UserAccount.objects.create(
            login_id="sup_b_tc038",
            full_name="Engr. Clara Reyes",
            passcode_hash=hash_passcode(self.passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.vpa = UserAccount.objects.create(
            login_id="vpa_tc038",
            full_name="Dr. Elena Mendoza",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.requester = UserAccount.objects.create(
            login_id="req_tc038",
            full_name="Prof. Mario Santos",
            passcode_hash=hash_passcode(self.passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )

        self.unit_a = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS form.",
            supervisor=self.unit_a_staff,
        )
        self.unit_a_staff.unit = self.unit_a
        self.unit_a_staff.save(update_fields=["unit"])

        self.unit_b = Unit.objects.create(
            name="Campus Security",
            budget_limit=Decimal("50000.00"),
            request_form_details="Security form.",
            supervisor=self.unit_b_staff,
        )
        self.unit_b_staff.unit = self.unit_b
        self.unit_b_staff.save(update_fields=["unit"])

        self.crew_a = CrewMember.objects.create(
            full_name="Lito Navarro",
            trade=CrewMember.Trade.CARPENTRY,
            maintenance_level=2,
            employment_type=CrewMember.EmploymentType.REGULAR,
            plumbing_area="None",
            status=CrewMember.Status.AVAILABLE,
            unit=self.unit_a,
        )
        self.crew_b = CrewMember.objects.create(
            full_name="Nestor Gomez",
            trade=CrewMember.Trade.GENERAL,
            maintenance_level=1,
            employment_type=CrewMember.EmploymentType.CONTRACTOR,
            plumbing_area="None",
            status=CrewMember.Status.AVAILABLE,
            unit=self.unit_b,
        )

        self.login_url = reverse("core:login")
        self.create_url = reverse("crew:create")

    def tearDown(self) -> None:
        cache.clear()

    def _login(self, user: UserAccount, passcode: str | None = None) -> None:
        self.client.logout()
        resp = self.client.post(
            self.login_url,
            data={"login_id": user.login_id, "passcode": passcode or self.passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def test_tc038_unit_staff_can_add_edit_and_remove_crew_in_own_unit(self) -> None:
        self._login(self.unit_a_staff)

        # Add plumber with plumbing_area=A (unit is forced to unit_a)
        create_resp = self.client.post(
            self.create_url,
            data={
                "full_name": "Arturo Mendoza",
                "trade": CrewMember.Trade.PLUMBING,
                "maintenance_level": "3",
                "employment_type": CrewMember.EmploymentType.PROJECT_EMPLOYEE,
                "plumbing_area": "A",
            },
            secure=True,
        )
        self.assertEqual(create_resp.status_code, 302)
        created = CrewMember.objects.get(full_name="Arturo Mendoza")
        self.assertEqual(created.unit_id, self.unit_a.unit_id)
        self.assertEqual(created.trade, CrewMember.Trade.PLUMBING)
        self.assertEqual(created.maintenance_level, 3)
        self.assertEqual(created.employment_type, CrewMember.EmploymentType.PROJECT_EMPLOYEE)
        self.assertEqual(created.plumbing_area, "A")
        self.assertEqual(created.status, CrewMember.Status.AVAILABLE)

        # Edit crew member within own unit (switch to Carpentry -> plumbing_area normalized to None)
        edit_url = reverse("crew:edit", kwargs={"crew_id": created.crew_id})
        edit_resp = self.client.post(
            edit_url,
            data={
                "full_name": "Arturo M. Mendoza",
                "trade": CrewMember.Trade.CARPENTRY,
                "maintenance_level": "4",
                "employment_type": CrewMember.EmploymentType.REGULAR,
                "plumbing_area": "A",
                "status": CrewMember.Status.UNAVAILABLE,
            },
            secure=True,
        )
        self.assertEqual(edit_resp.status_code, 302)
        created.refresh_from_db()
        self.assertEqual(created.full_name, "Arturo M. Mendoza")
        self.assertEqual(created.trade, CrewMember.Trade.CARPENTRY)
        self.assertEqual(created.maintenance_level, 4)
        self.assertEqual(created.employment_type, CrewMember.EmploymentType.REGULAR)
        self.assertEqual(created.plumbing_area, "None")
        self.assertEqual(created.status, CrewMember.Status.UNAVAILABLE)
        self.assertEqual(created.unit_id, self.unit_a.unit_id)

        # Remove unassigned crew member cleanly
        remove_url = reverse("crew:remove", kwargs={"crew_id": created.crew_id})
        remove_resp = self.client.post(remove_url, secure=True)
        self.assertEqual(remove_resp.status_code, 302)
        self.assertEqual(remove_resp["Location"], reverse("crew:dashboard"))
        self.assertFalse(CrewMember.objects.filter(crew_id=created.crew_id).exists())

    def test_tc038_removing_crew_assigned_to_open_task_is_refused_and_displays_task(self) -> None:
        req = ServiceRequest.objects.create(
            request_number="SR-2026-03801",
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Repair auditorium podium frame.",
            room_number="AUD1",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit_a,
        )
        open_task = Task.objects.create(
            description="Auditorium podium frame repair",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("2500.00"),
            planned_start=date(2026, 12, 14),
            planned_end=date(2026, 12, 15),
            status=Task.Status.IN_PROGRESS,
            request=req,
        )
        TaskAssignment.objects.create(task=open_task, crew=self.crew_a)

        self._login(self.unit_a_staff)
        remove_url = reverse("crew:remove", kwargs={"crew_id": self.crew_a.crew_id})
        resp = self.client.post(remove_url, secure=True)

        self.assertEqual(resp.status_code, 409)
        body = resp.content.decode("utf-8")
        self.assertIn(f"Task #{open_task.task_id}", body)
        self.assertIn(req.request_number, body)
        self.assertIn(open_task.description, body)
        self.assertTrue(CrewMember.objects.filter(crew_id=self.crew_a.crew_id).exists())

    def test_tc038_vpa_and_cross_unit_staff_are_excluded_from_crew_crud(self) -> None:
        edit_a_url = reverse("crew:edit", kwargs={"crew_id": self.crew_a.crew_id})
        remove_a_url = reverse("crew:remove", kwargs={"crew_id": self.crew_a.crew_id})

        # VPA excluded from CrewMember CRUD (BR-004)
        self._login(self.vpa, self.vpa_passcode)
        self.assertEqual(self.client.get(self.create_url, secure=True).status_code, 403)
        self.assertEqual(
            self.client.post(
                self.create_url,
                data={
                    "full_name": "VPA Blocked Crew",
                    "trade": CrewMember.Trade.GENERAL,
                    "maintenance_level": "2",
                    "employment_type": CrewMember.EmploymentType.REGULAR,
                    "plumbing_area": "None",
                },
                secure=True,
            ).status_code,
            403,
        )
        self.assertEqual(self.client.get(edit_a_url, secure=True).status_code, 403)
        self.assertEqual(self.client.post(remove_a_url, secure=True).status_code, 403)
        self.assertTrue(CrewMember.objects.filter(crew_id=self.crew_a.crew_id).exists())

        # Cross-unit staff (Unit B) blocked from editing or removing Unit A's crew
        self._login(self.unit_b_staff)
        self.assertEqual(self.client.get(edit_a_url, secure=True).status_code, 403)
        self.assertEqual(
            self.client.post(
                edit_a_url,
                data={
                    "full_name": "Tampered Name",
                    "trade": CrewMember.Trade.GENERAL,
                    "maintenance_level": "1",
                    "employment_type": CrewMember.EmploymentType.REGULAR,
                    "plumbing_area": "None",
                },
                secure=True,
            ).status_code,
            403,
        )
        self.assertEqual(self.client.post(remove_a_url, secure=True).status_code, 403)

        self.crew_a.refresh_from_db()
        self.assertEqual(self.crew_a.full_name, "Lito Navarro")
        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.DENIED_ACCESS,
                user=self.unit_b_staff,
            ).exists()
        )


@override_settings(
    FMS_DISPLAY_SIGNING_KEY="tc045-display-benchmark-signing-key",
    SESSION_COOKIE_SECURE=True,
    CSRF_COOKIE_SECURE=True,
)
class TaskDisplayPerformanceTC045Tests(TestCase):
    """TC-045 / NFR-002: Crew Task Display status filter and crew name search p95 <= 2.0s (target 1.0s) across 100 queries with 200 active/pending tasks."""

    @classmethod
    def setUpTestData(cls) -> None:
        cls.office = Office.objects.create(name="College of Engineering")
        cls.building = Building.objects.create(name="Engineering Building")
        cls.supervisor = UserAccount.objects.create(
            login_id="sup_tc045",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode("UnitStaff#2026!"),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        cls.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS standard form.",
            supervisor=cls.supervisor,
        )
        cls.supervisor.unit = cls.unit
        cls.supervisor.save(update_fields=["unit"])

        cls.requester = UserAccount.objects.create(
            login_id="req_tc045",
            full_name="Prof. Mario Santos",
            passcode_hash=hash_passcode("Requester#2026!"),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=cls.office,
        )

        # Create 20 crew members
        crew_names = [
            "Lito Navarro",
            "Dante Cruz",
            "Carlos Reyes",
            "Rico Dela Cruz",
            "Arturo Mendoza",
            "Nestor Gomez",
            "Pedro Santos",
            "Juan Bautista",
            "Mario Villanueva",
            "Roberto Lim",
            "Marco Aquino",
            "Edgar Flores",
            "Noel Garcia",
            "Victor Torres",
            "Dennis Ramos",
            "Allan Castillo",
            "Reynaldo Morales",
            "Fernando Castro",
            "Ernesto Rivera",
            "Rolando Diaz",
        ]
        crew_members = CrewMember.objects.bulk_create(
            [
                CrewMember(
                    full_name=name,
                    trade=CrewMember.Trade.PLUMBING if idx % 2 == 0 else CrewMember.Trade.CARPENTRY,
                    maintenance_level=(idx % 4) + 1,
                    status=CrewMember.Status.OCCUPIED,
                    unit=cls.unit,
                )
                for idx, name in enumerate(crew_names)
            ]
        )

        # Create 200 active/pending tasks scheduled on DISPLAY_WORKDAY
        requests = ServiceRequest.objects.bulk_create(
            [
                ServiceRequest(
                    request_number=f"SR-2026-{45000 + i:05d}",
                    job_type=ServiceRequest.JobType.PLUMBING,
                    work_category=ServiceRequest.WorkCategory.REPAIR,
                    details=f"Working day maintenance job #{i} on campus.",
                    room_number=f"R{(i % 50) + 1}",
                    status=ServiceRequest.Status.PROCESSED,
                    requester=cls.requester,
                    office=cls.office,
                    building=cls.building,
                    unit=cls.unit,
                )
                for i in range(200)
            ]
        )
        tasks = Task.objects.bulk_create(
            [
                Task(
                    description=f"FMS Display Task #{i}",
                    urgency=Task.Urgency.URGENT if i % 2 == 0 else Task.Urgency.NOT_URGENT,
                    cost_class=Task.CostClass.AFFORDABLE,
                    priority_level=(i % 4) + 1,
                    estimated_total_cost=Decimal("2000.00"),
                    planned_start=DISPLAY_WORKDAY,
                    planned_end=DISPLAY_WORKDAY,
                    status=Task.Status.IN_PROGRESS if i % 2 == 0 else Task.Status.PENDING,
                    request=sr,
                )
                for i, sr in enumerate(requests)
            ]
        )
        TaskAssignment.objects.bulk_create(
            [
                TaskAssignment(
                    task=task,
                    crew=crew_members[i % len(crew_members)],
                )
                for i, task in enumerate(tasks)
            ]
        )

        cls.token = signing.dumps(
            {"unit_id": cls.unit.unit_id},
            key="tc045-display-benchmark-signing-key",
            salt="crew.task-display",
            compress=True,
        )
        cls.data_url = reverse("crew:task_display_data", kwargs={"token": cls.token})

    @staticmethod
    def _percentile(samples: list[float], pct: float) -> float:
        ordered = sorted(samples)
        idx = max(0, min(len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1)))))
        return ordered[idx]

    def test_tc045_100_status_and_crew_search_queries_under_2s_for_200_tasks(self) -> None:
        import time
        from pathlib import Path

        from django.db import connection
        from django.test.utils import CaptureQueriesContext

        # Verify client-side script uses DocumentFragment for zero-reload batched DOM updates
        js_source = Path("static/js/task-display.js").read_text(encoding="utf-8")
        self.assertIn("createDocumentFragment", js_source)
        self.assertIn('event.preventDefault()', js_source)

        query_matrix = [
            {"status": "Pending"},
            {"status": "In Progress"},
            {"crew": "Navarro"},
            {"crew": "Cruz"},
            {"status": "In Progress", "crew": "Navarro"},
            {"status": "Pending", "crew": "Cruz"},
            {"crew": "Reyes"},
            {"status": "Pending", "crew": "Mendoza"},
            {"crew": "NoSuchCrewMember"},
            {},
        ]

        timings: list[float] = []
        with patch("crew.views.timezone.localdate", return_value=DISPLAY_WORKDAY):
            # Verify bounded query count (<= 4 queries per JSON filter/search request)
            with CaptureQueriesContext(connection) as ctx:
                warm = self.client.get(self.data_url, data={"status": "In Progress", "crew": "Navarro"}, secure=True)
            self.assertEqual(warm.status_code, 200)
            self.assertLessEqual(len(ctx), 4)
            warm_payload = warm.json()
            self.assertEqual(len(warm_payload["tasks"]), 10)
            for item in warm_payload["tasks"]:
                self.assertEqual(item["status"], Task.Status.IN_PROGRESS)
                self.assertTrue(any("navarro" in name.lower() for name in item["crew_names"]))

            # Execute 100 timed status filter and crew name search queries
            for idx in range(100):
                params = query_matrix[idx % len(query_matrix)]
                t0 = time.perf_counter()
                resp = self.client.get(self.data_url, data=params, secure=True)
                elapsed = time.perf_counter() - t0
                self.assertEqual(resp.status_code, 200)
                timings.append(elapsed)

        p50 = self._percentile(timings, 50)
        p95 = self._percentile(timings, 95)
        max_time = max(timings)

        print(
            f"\n[TC-045 Benchmark Report | 200 working-day tasks | 100 filter/search queries]\n"
            f"  Crew Task Display (IF-004/FR-040): p50={p50:.4f}s  p95={p95:.4f}s  max={max_time:.4f}s"
        )

        self.assertLessEqual(p95, 2.0)
        self.assertLessEqual(p95, 1.0)


@override_settings(
    SESSION_COOKIE_SECURE=True,
    CSRF_COOKIE_SECURE=True,
    FMS_DISPLAY_SIGNING_KEY="phase6-display-signing-key",
)
class Phase6CrewHTMXAndDisplayTests(TestCase):
    """Verify Phase 6 HTMX roster partials, role-check fix, and Tailwind/Alpine FMS task display."""

    def setUp(self) -> None:
        cache.clear()
        self.unit_passcode = "UnitCrewPass#15"
        self.vpa_passcode = "VpaCrew#2026!!Safe20"
        self.unit_staff = UserAccount.objects.create(
            login_id="phase6_unit_01",
            full_name="Unit Staff Phase 6",
            passcode_hash=hash_passcode(self.unit_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.vpa = UserAccount.objects.create(
            login_id="phase6_vpa_01",
            full_name="VPA Phase 6",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Phase 6 Electrical Unit",
            request_form_details="Electrical intake.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])

        self.crew_avail = CrewMember.objects.create(
            full_name="Elena Available",
            trade=CrewMember.Trade.CARPENTRY,
            maintenance_level=3,
            status=CrewMember.Status.AVAILABLE,
            unit=self.unit,
        )
        self.crew_unavail = CrewMember.objects.create(
            full_name="Mateo Leave",
            trade=CrewMember.Trade.GENERAL,
            maintenance_level=2,
            status=CrewMember.Status.UNAVAILABLE,
            unit=self.unit,
        )

    def _login_as(self, user: UserAccount) -> None:
        self.client.post(reverse("core:logout"), secure=True)
        passcode = self.vpa_passcode if user.role == UserAccount.Role.VPA else self.unit_passcode
        resp = self.client.post(
            reverse("core:login"),
            data={"login_id": user.login_id, "passcode": passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def test_roster_htmx_filter_returns_partial_with_vary_header(self) -> None:
        self._login_as(self.unit_staff)
        response = self.client.get(
            reverse("crew:dashboard"),
            data={"status": "Available"},
            HTTP_HX_REQUEST="true",
            secure=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("HX-Request", response.headers.get("Vary", ""))
        body = response.content.decode("utf-8")
        self.assertIn('id="crew-roster-region"', body)
        self.assertIn("Total: 1", body)
        self.assertIn(self.crew_avail.full_name, body)
        self.assertNotIn(self.crew_unavail.full_name, body)
        self.assertNotIn("<!DOCTYPE html>", body)

    def test_roster_htmx_invalid_filter_returns_400_partial(self) -> None:
        self._login_as(self.unit_staff)
        response = self.client.get(
            reverse("crew:dashboard"),
            data={"limit": "9999"},
            HTTP_HX_REQUEST="true",
            secure=True,
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("HX-Request", response.headers.get("Vary", ""))
        body = response.content.decode("utf-8")
        self.assertIn('role="alert"', body)
        self.assertNotIn("<!DOCTYPE html>", body)

    def test_unit_staff_sees_add_edit_remove_controls_and_vpa_does_not(self) -> None:
        create_url = reverse("crew:create")
        detail_url = reverse("crew:detail", kwargs={"crew_id": self.crew_avail.crew_id})
        edit_url = reverse("crew:edit", kwargs={"crew_id": self.crew_avail.crew_id})
        remove_url = reverse("crew:remove", kwargs={"crew_id": self.crew_avail.crew_id})

        self._login_as(self.unit_staff)
        staff_roster = self.client.get(reverse("crew:dashboard"), secure=True)
        self.assertEqual(staff_roster.status_code, 200)
        self.assertContains(staff_roster, "Add crew member")
        self.assertContains(staff_roster, f'href="{create_url}"')

        staff_detail = self.client.get(detail_url, secure=True)
        self.assertEqual(staff_detail.status_code, 200)
        self.assertContains(staff_detail, f'href="{edit_url}"')
        self.assertContains(staff_detail, f'action="{remove_url}"')

        self._login_as(self.vpa)
        vpa_roster = self.client.get(reverse("crew:dashboard"), secure=True)
        self.assertEqual(vpa_roster.status_code, 200)
        self.assertNotContains(vpa_roster, f'href="{create_url}"')

        vpa_detail = self.client.get(detail_url, secure=True)
        self.assertEqual(vpa_detail.status_code, 200)
        self.assertNotContains(vpa_detail, f'href="{edit_url}"')
        self.assertNotContains(vpa_detail, f'action="{remove_url}"')

    def test_task_display_uses_compiled_app_css_alpine_and_renders_overdue_badge(self) -> None:
        token = signing.dumps(
            {"unit_id": self.unit.unit_id},
            key="phase6-display-signing-key",
            salt="crew.task-display",
            compress=True,
        )
        overdue_payload = [
            {
                "task_id": 901,
                "description": "Replace main panel breaker",
                "request_number": "REQ-2026-901",
                "priority_level": 4,
                "planned_start": "2026-12-01",
                "planned_end": "2026-12-02",
                "urgency": Task.Urgency.URGENT,
                "status": Task.Status.IN_PROGRESS,
                "crew_names": [self.crew_avail.full_name],
            }
        ]
        with (
            patch("crew.views.timezone.localdate", return_value=DISPLAY_WORKDAY),
            patch("crew.views.list_task_display_payload", return_value=overdue_payload),
        ):
            response = self.client.get(reverse("crew:task_display", kwargs={"token": token}), secure=True)

        self.assertEqual(response.status_code, 200)
        self.assertNotIn(SESSION_USER_ID_KEY, self.client.session)
        body = response.content.decode("utf-8")
        self.assertIn("css/app.css", body)
        self.assertIn("js/vendor/alpine.min.js", body)
        self.assertIn("js/task-display.js", body)
        self.assertNotIn("design-system.css", body)
        self.assertNotIn("task-display.css", body)
        self.assertIn("Replace main panel breaker", body)
        self.assertIn(">Overdue<", body)

