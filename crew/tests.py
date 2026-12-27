"""Unit tests for the Crew Roster and Public Task Display (IF-014, SRS v3.1 baseline)."""

from datetime import datetime
from zoneinfo import ZoneInfo

from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse

from core.auth import hash_passcode
from core.models import Building, CrewMember, Office, PriorityLevel, ServiceRequest, Task, TaskAssignment, Unit, UserAccount
from crew.services import list_crew_for_actor, list_task_display_payload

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
