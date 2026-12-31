"""Unit tests for the Crew Roster and Public Task Display (IF-014, SRS v3.1 baseline)."""

from datetime import datetime
from zoneinfo import ZoneInfo

from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse

from core.auth import ACCESS_DENIED_MESSAGE, hash_passcode
from core.models import (
    AuditLogEntry,
    Building,
    CrewMember,
    Office,
    PlumbingArea,
    PriorityLevel,
    ServiceRequest,
    Task,
    TaskAssignment,
    Unit,
    UserAccount,
)
from crew.services import (
    CrewAccessDeniedError,
    get_crew_member_for_actor,
    list_crew_for_actor,
    list_task_display_payload,
    resolve_crew_display_status,
)

MANILA_TZ = ZoneInfo("Asia/Manila")


@override_settings(
    SESSION_COOKIE_SECURE=True,
    CSRF_COOKIE_SECURE=True,
    FMS_DISPLAY_SIGNING_KEY="test-only-fms-display-signing-key",
)
class CrewBaselineTests(TestCase):
    """Verify Crew v3.1 split names, On Leave derivation, and layered display payload."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="CCS")
        self.building = Building.objects.create(name="Uy Building")
        self.passcode = "Crew#2026!Pass"
        self.staff = UserAccount.objects.create(
            login_id="CREW-STAFF",
            given_name="Mario",
            family_name="Reyes",
            passcode_hash=hash_passcode(self.passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.staff,
        )
        self.staff.unit = self.unit
        self.staff.save(update_fields=["unit"])
        self.crew_avail = CrewMember.objects.create(
            given_name="Arturo",
            family_name="Mendoza",
            maintenance_level=3,
            status=CrewMember.Status.AVAILABLE,
            unit=self.unit,
        )
        self.crew_leave = CrewMember.objects.create(
            given_name="Bruno",
            family_name="Navarro",
            maintenance_level=2,
            status=CrewMember.Status.ON_LEAVE,
            unit=self.unit,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_crew_roster_and_display_payload(self) -> None:
        page = list_crew_for_actor(self.staff)
        self.assertEqual(page.total, 2)
        statuses = {m.crew_id: m.display_status for m in page.items}
        self.assertEqual(statuses[self.crew_avail.crew_id], CrewMember.Status.AVAILABLE)
        self.assertEqual(statuses[self.crew_leave.crew_id], CrewMember.Status.ON_LEAVE)

        sr = ServiceRequest.objects.create(
            request_number="SR-2026-00099",
            details="Repair wooden door frame.",
            room_number="101",
            requester=self.staff,
            office=self.office,
            building=self.building,
            unit=self.unit,
            status=ServiceRequest.Status.PROCESSED,
        )
        task = Task.objects.create(
            description="Replace door hinge",
            priority_level=PriorityLevel.RED,
            planned_start=datetime(2026, 12, 3, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 12, 3, 17, 0, tzinfo=MANILA_TZ),
            status=Task.Status.PENDING,
            request=sr,
        )
        TaskAssignment.objects.create(task=task, crew=self.crew_avail)
        payload = list_task_display_payload(
            self.unit.unit_id,
            today=datetime(2026, 12, 3, 10, 0, tzinfo=MANILA_TZ).date(),
            crew_query="Mendoza",
        )
        self.assertEqual(len(payload), 1)
        self.assertEqual(payload[0]["priority_level"], PriorityLevel.RED)
        self.assertNotIn("urgency", payload[0])
        self.assertEqual(payload[0]["crew_names"], ["Arturo Mendoza"])


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class CrewUnitScopedCRUDTC038Tests(TestCase):
    """TC-038 / FR-038: Unit-scoped Crew Roster CRUD (split names, no trade/employment_type, open-task & history guards, RBAC)."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Crew#038!Pass"
        hashed = hash_passcode(self.passcode)
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")

        self.staff_a = UserAccount.objects.create(
            login_id="SEC-038A",
            given_name="Lorna",
            family_name="Cruz",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_a = Unit.objects.create(
            name="FMS Unit A 038",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="Unit A guidance.",
            supervisor=self.staff_a,
        )
        self.staff_a.unit = self.unit_a
        self.staff_a.save(update_fields=["unit"])

        self.staff_b = UserAccount.objects.create(
            login_id="SEC-038B",
            given_name="Nilo",
            family_name="Gomez",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_b = Unit.objects.create(
            name="FMS Unit B 038",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="Unit B guidance.",
            supervisor=self.staff_b,
        )
        self.staff_b.unit = self.unit_b
        self.staff_b.save(update_fields=["unit"])

        self.vpa = UserAccount.objects.create(
            login_id="VPA-038",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hashed,
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.director = UserAccount.objects.create(
            login_id="DIR-038",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.requester = UserAccount.objects.create(
            login_id="REQ-038",
            given_name="Ana",
            family_name="Santos",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )

        self.crew_b = CrewMember.objects.create(
            given_name="Dante",
            family_name="Villanueva",
            maintenance_level=4,
            plumbing_area=PlumbingArea.A,
            unit=self.unit_b,
        )
        self.client.post(
            reverse("core:login"),
            data={"login_id": self.staff_a.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_add_edit_and_remove_unassigned_crew_with_split_names_and_no_trade_or_employment_type(self) -> None:
        form_resp = self.client.get(reverse("crew:create"), secure=True)
        self.assertEqual(form_resp.status_code, 200)
        form_html = form_resp.content.decode("utf-8")
        self.assertIn('name="given_name"', form_html)
        self.assertIn('name="family_name"', form_html)
        self.assertIn('name="maintenance_level"', form_html)
        self.assertIn('name="plumbing_area"', form_html)
        self.assertNotIn('name="trade"', form_html)
        self.assertNotIn('name="employment_type"', form_html)

        # Invalid maintenance_level rejected with 400 + aria-invalid
        bad = self.client.post(
            reverse("crew:create"),
            data={"given_name": "Roberto", "family_name": "Ramos", "maintenance_level": 9, "plumbing_area": "A"},
            secure=True,
        )
        self.assertEqual(bad.status_code, 400)
        self.assertIn('aria-invalid="true"', bad.content.decode("utf-8"))

        # Valid create persists strictly under staff_a.unit
        create_resp = self.client.post(
            reverse("crew:create"),
            data={
                "given_name": "Roberto",
                "family_name": "Ramos",
                "maintenance_level": 3,
                "plumbing_area": PlumbingArea.B,
            },
            secure=True,
        )
        self.assertEqual(create_resp.status_code, 302)
        member = CrewMember.objects.get(given_name="Roberto", family_name="Ramos")
        self.assertEqual(member.unit_id, self.unit_a.unit_id)
        self.assertEqual(member.plumbing_area, PlumbingArea.B)

        # Roster shows only Unit A crew (never Unit B crew)
        roster_html = self.client.get(reverse("crew:dashboard"), secure=True).content.decode("utf-8")
        self.assertIn("Roberto Ramos", roster_html)
        self.assertNotIn("Dante Villanueva", roster_html)

        # Edit crew member
        edit_resp = self.client.post(
            reverse("crew:edit", kwargs={"crew_id": member.crew_id}),
            data={
                "given_name": "Roberto Jr.",
                "family_name": "Ramos",
                "maintenance_level": 4,
                "plumbing_area": PlumbingArea.A,
                "status": CrewMember.Status.AVAILABLE,
            },
            secure=True,
        )
        self.assertEqual(edit_resp.status_code, 302)
        member.refresh_from_db()
        self.assertEqual(member.given_name, "Roberto Jr.")
        self.assertEqual(member.maintenance_level, 4)
        self.assertEqual(member.plumbing_area, PlumbingArea.A)

        # Remove unassigned crew member with zero history succeeds
        rem_resp = self.client.post(reverse("crew:remove", kwargs={"crew_id": member.crew_id}), secure=True)
        self.assertEqual(rem_resp.status_code, 302)
        self.assertFalse(CrewMember.objects.filter(crew_id=member.crew_id).exists())

    def test_remove_blocked_with_409_when_assigned_to_open_task_or_has_assignment_history(self) -> None:
        member = CrewMember.objects.create(
            given_name="Ernesto",
            family_name="Aquino",
            maintenance_level=2,
            status=CrewMember.Status.OCCUPIED,
            unit=self.unit_a,
        )
        sr = ServiceRequest.objects.create(
            request_number="SR-2026-03801",
            source=ServiceRequest.Source.WEB,
            room_number="108",
            details="Repair leaking riser shutoff valve.",
            status=ServiceRequest.Status.PROCESSED,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit_a,
        )
        task = Task.objects.create(
            description="Replace brass gate valve on riser 2.",
            priority_level=PriorityLevel.RED,
            planned_start=datetime(2026, 5, 11, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 11, 12, 0, tzinfo=MANILA_TZ),
            status=Task.Status.IN_PROGRESS,
            request=sr,
        )
        assignment = TaskAssignment.objects.create(task=task, crew=member)

        # Open-task block returns 409 and lists blocking open task
        blocked = self.client.post(reverse("crew:remove", kwargs={"crew_id": member.crew_id}), secure=True)
        self.assertEqual(blocked.status_code, 409)
        html = blocked.content.decode("utf-8")
        self.assertIn("SR-2026-03801", html)
        self.assertIn("Replace brass gate valve on riser 2.", html)
        self.assertTrue(CrewMember.objects.filter(crew_id=member.crew_id).exists())

        # Historical assignment (released + task Finished) is also protected via ProtectedError -> 409
        assignment.released_at = datetime(2026, 5, 11, 11, 30, tzinfo=MANILA_TZ)
        assignment.save(update_fields=["released_at"])
        task.status = Task.Status.FINISHED
        task.save(update_fields=["status"])
        hist_blocked = self.client.post(reverse("crew:remove", kwargs={"crew_id": member.crew_id}), secure=True)
        self.assertEqual(hist_blocked.status_code, 409)
        self.assertIn("historical task assignments exist", hist_blocked.content.decode("utf-8"))
        self.assertTrue(CrewMember.objects.filter(crew_id=member.crew_id).exists())

    def test_cross_unit_vpa_director_and_requester_blocked_with_403_access_denied(self) -> None:
        # Cross-unit staff_a attempting detail/edit/remove on Unit B's crew_b -> 403 + Denied access audit
        for url in (
            reverse("crew:detail", kwargs={"crew_id": self.crew_b.crew_id}),
            reverse("crew:edit", kwargs={"crew_id": self.crew_b.crew_id}),
        ):
            r = self.client.get(url, secure=True)
            self.assertEqual(r.status_code, 403)
            self.assertEqual(r.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
        r_del = self.client.post(reverse("crew:remove", kwargs={"crew_id": self.crew_b.crew_id}), secure=True)
        self.assertEqual(r_del.status_code, 403)
        self.assertTrue(CrewMember.objects.filter(crew_id=self.crew_b.crew_id).exists())
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.staff_a,
                action=AuditLogEntry.Action.DENIED_ACCESS,
            ).exists()
        )

        # VPA, Unit Director, and Requester denied across service & HTTP layers (NFR-016, NFR-018)
        for actor in (self.vpa, self.director, self.requester):
            with self.subTest(role=actor.role):
                with self.assertRaises(CrewAccessDeniedError):
                    list_crew_for_actor(actor)
                with self.assertRaises(CrewAccessDeniedError):
                    get_crew_member_for_actor(actor, self.crew_b.crew_id)
                self.client.logout()
                self.client.post(
                    reverse("core:login"),
                    data={"login_id": actor.login_id, "passcode": self.passcode},
                    secure=True,
                )
                for method, url in (
                    ("GET", reverse("crew:dashboard")),
                    ("GET", reverse("crew:create")),
                    ("POST", reverse("crew:create")),
                    ("GET", reverse("crew:edit", kwargs={"crew_id": self.crew_b.crew_id})),
                    ("POST", reverse("crew:remove", kwargs={"crew_id": self.crew_b.crew_id})),
                ):
                    resp = (
                        self.client.post(url, secure=True)
                        if method == "POST"
                        else self.client.get(url, secure=True)
                    )
                    self.assertEqual(resp.status_code, 403)
                    self.assertEqual(resp.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class CrewOnLeaveToggleTC200Tests(TestCase):
    """TC-200 / FR-065: Toggle CrewMember status between On Leave and Available (retiring Unavailable)."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Crew#200!Pass"
        hashed = hash_passcode(self.passcode)
        self.office = Office.objects.create(name="College of Arts")
        self.building = Building.objects.create(name="Roblee Hall")

        self.staff_a = UserAccount.objects.create(
            login_id="SEC-200A",
            given_name="Lorna",
            family_name="Cruz",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_a = Unit.objects.create(
            name="FMS Unit A 200",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="Unit A guidance.",
            supervisor=self.staff_a,
        )
        self.staff_a.unit = self.unit_a
        self.staff_a.save(update_fields=["unit"])

        self.staff_b = UserAccount.objects.create(
            login_id="SEC-200B",
            given_name="Nilo",
            family_name="Gomez",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_b = Unit.objects.create(
            name="FMS Unit B 200",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="Unit B guidance.",
            supervisor=self.staff_b,
        )
        self.staff_b.unit = self.unit_b
        self.staff_b.save(update_fields=["unit"])

        self.crew_a = CrewMember.objects.create(
            given_name="Pedro",
            family_name="Salazar",
            maintenance_level=3,
            status=CrewMember.Status.AVAILABLE,
            unit=self.unit_a,
        )
        self.crew_b = CrewMember.objects.create(
            given_name="Tomas",
            family_name="Dizon",
            maintenance_level=2,
            status=CrewMember.Status.AVAILABLE,
            unit=self.unit_b,
        )
        self.client.post(
            reverse("core:login"),
            data={"login_id": self.staff_a.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_toggle_on_leave_and_available_htmx_and_full_page_and_reject_retired_unavailable(self) -> None:
        url = reverse("crew:toggle_status", kwargs={"crew_id": self.crew_a.crew_id})

        # Retired "Unavailable" value rejected with 400
        bad = self.client.post(url, data={"status": "Unavailable"}, secure=True)
        self.assertEqual(bad.status_code, 400)
        self.crew_a.refresh_from_db()
        self.assertEqual(self.crew_a.status, CrewMember.Status.AVAILABLE)

        # Toggle to On Leave via HTMX from roster
        r_leave = self.client.post(
            url,
            data={"status": CrewMember.Status.ON_LEAVE, "surface": "roster"},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(r_leave.status_code, 200)
        self.assertIn("On Leave", r_leave.content.decode("utf-8"))
        self.crew_a.refresh_from_db()
        self.assertEqual(self.crew_a.status, CrewMember.Status.ON_LEAVE)

        # Toggle back to Available via full-page detail action
        r_avail = self.client.post(
            url,
            data={"status": CrewMember.Status.AVAILABLE, "surface": "detail"},
            secure=True,
        )
        self.assertEqual(r_avail.status_code, 302)
        self.crew_a.refresh_from_db()
        self.assertEqual(self.crew_a.status, CrewMember.Status.AVAILABLE)

        # Cross-unit toggle denied with 403 + Denied access audit
        other_url = reverse("crew:toggle_status", kwargs={"crew_id": self.crew_b.crew_id})
        forbidden = self.client.post(other_url, data={"status": CrewMember.Status.ON_LEAVE}, secure=True)
        self.assertEqual(forbidden.status_code, 403)
        self.crew_b.refresh_from_db()
        self.assertEqual(self.crew_b.status, CrewMember.Status.AVAILABLE)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class CrewAvailabilityDisplayTC201Tests(TestCase):
    """TC-201 / FR-066: Derive Available display_status for unassigned crew while retaining On Leave overrides."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Crew#201!Pass"
        hashed = hash_passcode(self.passcode)
        self.office = Office.objects.create(name="University Library")
        self.building = Building.objects.create(name="Luce Library")
        self.staff = UserAccount.objects.create(
            login_id="SEC-201",
            given_name="Lorna",
            family_name="Cruz",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS Unit 201",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.staff,
        )
        self.staff.unit = self.unit
        self.staff.save(update_fields=["unit"])

        # 1) Unassigned crew with stale stored OCCUPIED status -> derives to Available
        self.crew_stale_occ = CrewMember.objects.create(
            given_name="Alberto",
            family_name="Reyes",
            maintenance_level=2,
            status=CrewMember.Status.OCCUPIED,
            unit=self.unit,
        )
        # 2) Unassigned crew manually set On Leave -> retains On Leave
        self.crew_on_leave = CrewMember.objects.create(
            given_name="Benigno",
            family_name="Santos",
            maintenance_level=3,
            status=CrewMember.Status.ON_LEAVE,
            unit=self.unit,
        )
        # 3) Actively assigned crew on open task -> derives to Occupied
        self.crew_busy = CrewMember.objects.create(
            given_name="Cesar",
            family_name="Mendoza",
            maintenance_level=4,
            status=CrewMember.Status.AVAILABLE,
            unit=self.unit,
        )
        sr = ServiceRequest.objects.create(
            request_number="SR-2026-20101",
            source=ServiceRequest.Source.WEB,
            room_number="101",
            details="Repair reading table electrical floor box.",
            status=ServiceRequest.Status.PROCESSED,
            office=self.office,
            building=self.building,
            requester=self.staff,
            unit=self.unit,
        )
        task = Task.objects.create(
            description="Replace damaged floor outlet cover.",
            priority_level=PriorityLevel.ORANGE,
            planned_start=datetime(2026, 5, 11, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 11, 12, 0, tzinfo=MANILA_TZ),
            status=Task.Status.IN_PROGRESS,
            request=sr,
        )
        TaskAssignment.objects.create(task=task, crew=self.crew_busy)

        self.client.post(
            reverse("core:login"),
            data={"login_id": self.staff.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_derived_display_status_and_htmx_availability_filters(self) -> None:
        self.assertEqual(
            resolve_crew_display_status(stored_status=CrewMember.Status.OCCUPIED, has_active_assignment=False),
            CrewMember.Status.AVAILABLE,
        )
        self.assertEqual(
            resolve_crew_display_status(stored_status=CrewMember.Status.ON_LEAVE, has_active_assignment=False),
            CrewMember.Status.ON_LEAVE,
        )
        self.assertEqual(
            resolve_crew_display_status(stored_status=CrewMember.Status.AVAILABLE, has_active_assignment=True),
            CrewMember.Status.OCCUPIED,
        )

        # HTMX filter for Available -> only Alberto Reyes (stale stored OCCUPIED derived as Available)
        r_avail = self.client.get(
            reverse("crew:dashboard"),
            data={"status": CrewMember.Status.AVAILABLE},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(r_avail.status_code, 200)
        avail_html = r_avail.content.decode("utf-8")
        self.assertIn("Alberto Reyes", avail_html)
        self.assertNotIn("Benigno Santos", avail_html)
        self.assertNotIn("Cesar Mendoza", avail_html)

        # HTMX filter for Occupied -> only Cesar Mendoza
        r_occ = self.client.get(
            reverse("crew:dashboard"),
            data={"status": CrewMember.Status.OCCUPIED},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(r_occ.status_code, 200)
        occ_html = r_occ.content.decode("utf-8")
        self.assertIn("Cesar Mendoza", occ_html)
        self.assertNotIn("Alberto Reyes", occ_html)
        self.assertNotIn("Benigno Santos", occ_html)

        # HTMX filter for On Leave -> only Benigno Santos
        r_leave = self.client.get(
            reverse("crew:dashboard"),
            data={"status": CrewMember.Status.ON_LEAVE},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(r_leave.status_code, 200)
        leave_html = r_leave.content.decode("utf-8")
        self.assertIn("Benigno Santos", leave_html)
        self.assertNotIn("Alberto Reyes", leave_html)
        self.assertNotIn("Cesar Mendoza", leave_html)

        # Retired "Unavailable" filter query rejected with HTTP 400
        r_bad = self.client.get(
            reverse("crew:dashboard"),
            data={"status": "Unavailable"},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(r_bad.status_code, 400)
