"""Unit tests for the Unit Director user-class application (IF-011)."""

from datetime import datetime
from unittest.mock import patch
from zoneinfo import ZoneInfo

from django.core.cache import cache
from django.db import DatabaseError
from django.test import TestCase, override_settings
from django.urls import reverse

from core.auth import ACCESS_DENIED_MESSAGE, hash_passcode
from core.models import (
    AuditLogEntry,
    Building,
    EscalationLevel,
    Notification,
    Office,
    PriorityLevel,
    ServiceRequest,
    Task,
    Unit,
    UserAccount,
)
from core.triage import TRIAGE_CATEGORY_CHOICES, calculate_target_completion

MANILA_TZ = ZoneInfo("Asia/Manila")


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class DirectorLoginTC182Tests(TestCase):
    """TC-182 / FR-047: Unit Director login with Employee ID, dynamic passcode, and 5s cooldown."""

    def setUp(self) -> None:
        cache.clear()
        self.director_passcode = "Dir#2026!OK"
        self.director = UserAccount.objects.create(
            login_id="DIR-182",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hash_passcode(self.director_passcode),
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.inactive_director = UserAccount.objects.create(
            login_id="DIR-INACT",
            given_name="Rosa",
            family_name="Cruz",
            passcode_hash=hash_passcode("Dir#Inactive1"),
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=False,
        )
        self.vpa = UserAccount.objects.create(
            login_id="VPA-DIR",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hash_passcode("Vpa#2026!Dir"),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.office = Office.objects.create(name="College of Nursing")
        self.requester = UserAccount.objects.create(
            login_id="REQ-DIR",
            given_name="Liza",
            family_name="Santos",
            passcode_hash=hash_passcode("Req#2026!Dir"),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.staff = UserAccount.objects.create(
            login_id="SUP-DIR",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hash_passcode("Sup#2026!Dir"),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS Director Test",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.staff,
        )
        self.staff.unit = self.unit
        self.staff.save(update_fields=["unit"])

    def tearDown(self) -> None:
        cache.clear()

    def test_director_login_page_uses_employee_id_and_no_fixed_length_copy(self) -> None:
        resp = self.client.get(reverse("director:login"), secure=True)
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode("utf-8")
        self.assertIn("Employee ID", html)
        self.assertIn('name="login_id"', html)
        self.assertNotIn("20-character", html)
        self.assertNotIn("15-character", html)

    def test_valid_director_login_rotates_session_and_redirects(self) -> None:
        self.client.get(reverse("director:login"), secure=True)
        session_before = self.client.session.session_key
        resp = self.client.post(
            reverse("director:login"),
            data={"login_id": self.director.login_id, "passcode": self.director_passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], reverse("director:dashboard"))
        self.assertNotEqual(self.client.session.session_key, session_before)

    def test_missing_fields_returns_400(self) -> None:
        resp = self.client.post(reverse("director:login"), data={"login_id": "", "passcode": ""}, secure=True)
        self.assertEqual(resp.status_code, 400)

    def test_unknown_id_wrong_passcode_inactive_and_cooldown(self) -> None:
        with patch("core.auth.verify_dummy_passcode") as dummy_mock:
            unknown = self.client.post(
                reverse("director:login"),
                data={"login_id": "DIR-MISSING", "passcode": "Wrong#Pass1"},
                secure=True,
            )
        self.assertEqual(unknown.status_code, 401)
        dummy_mock.assert_called_once()

        wrong = self.client.post(
            reverse("director:login"),
            data={"login_id": self.director.login_id, "passcode": "Wrong#Pass1"},
            secure=True,
        )
        self.assertEqual(wrong.status_code, 401)
        self.assertEqual(wrong.get("Retry-After"), "5")
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.director,
                action=AuditLogEntry.Action.DENIED_ACCESS,
            ).exists()
        )

        blocked = self.client.post(
            reverse("director:login"),
            data={"login_id": self.director.login_id, "passcode": self.director_passcode},
            secure=True,
        )
        self.assertEqual(blocked.status_code, 429)
        self.assertTrue(blocked.has_header("Retry-After"))

        inactive = self.client.post(
            reverse("director:login"),
            data={"login_id": self.inactive_director.login_id, "passcode": "Dir#Inactive1"},
            secure=True,
        )
        self.assertEqual(inactive.status_code, 401)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.inactive_director,
                action=AuditLogEntry.Action.DENIED_ACCESS,
            ).exists()
        )

    def test_other_logged_in_roles_blocked_from_director_login(self) -> None:
        cases = [
            (self.requester, "Req#2026!Dir"),
            (self.staff, "Sup#2026!Dir"),
            (self.vpa, "Vpa#2026!Dir"),
        ]
        for user, passcode in cases:
            with self.subTest(role=user.role):
                self.client.logout()
                self.client.post(
                    reverse("core:login"),
                    data={"login_id": user.login_id, "passcode": passcode},
                    secure=True,
                )
                resp = self.client.get(reverse("director:login"), secure=True)
                self.assertEqual(resp.status_code, 403)
                self.assertEqual(resp.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
                self.assertTrue(
                    AuditLogEntry.objects.filter(
                        user=user,
                        action=AuditLogEntry.Action.DENIED_ACCESS,
                    ).exists()
                )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class DirectorRequesterApprovalTC188Tests(TestCase):
    """TC-188 / FR-053: Unit Director approves pending requester registration (full-page, HTMX, rollback)."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Nursing")
        self.dir_pass = "Dir#188!Pass"
        self.req_pass = "Req#188!Pass"
        self.director = UserAccount.objects.create(
            login_id="DIR-188",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hash_passcode(self.dir_pass),
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.pending = UserAccount.objects.create(
            login_id="DREQ-188",
            given_name="Maria",
            family_name="Santos",
            passcode_hash=hash_passcode(self.req_pass),
            role=UserAccount.Role.REQUESTER,
            affiliation="Faculty",
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
            office=self.office,
        )
        self.client.post(
            reverse("director:login"),
            data={"login_id": self.director.login_id, "passcode": self.dir_pass},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_director_approves_requester_and_audits_director_decision(self) -> None:
        page = self.client.get(reverse("director:approvals"), secure=True)
        self.assertEqual(page.status_code, 200)
        self.assertIn("Employee ID", page.content.decode("utf-8"))
        self.assertIn("DREQ-188", page.content.decode("utf-8"))

        resp = self.client.post(
            reverse("director:requester_approve", kwargs={"user_id": self.pending.user_id}),
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Approved requester DREQ-188.", resp.content.decode("utf-8"))
        self.pending.refresh_from_db()
        self.assertEqual(self.pending.account_status, UserAccount.AccountStatus.ACTIVE)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.director,
                action=AuditLogEntry.Action.DIRECTOR_DECISION,
                old_value=UserAccount.AccountStatus.PENDING,
                new_value=UserAccount.AccountStatus.ACTIVE,
            ).exists()
        )

        self.client.logout()
        login_resp = self.client.post(
            reverse("requester:login"),
            data={"login_id": self.pending.login_id, "passcode": self.req_pass},
            secure=True,
        )
        self.assertEqual(login_resp.status_code, 302)

    def test_director_approve_db_failure_rolls_back(self) -> None:
        from django.db import DatabaseError

        with patch("core.approvals.AuditLogEntry.objects.create", side_effect=DatabaseError("audit fail")):
            resp = self.client.post(
                reverse("director:requester_approve", kwargs={"user_id": self.pending.user_id}),
                secure=True,
            )
        self.assertEqual(resp.status_code, 500)
        self.assertIn("Approval not saved. Try again.", resp.content.decode("utf-8"))
        self.pending.refresh_from_db()
        self.assertEqual(self.pending.account_status, UserAccount.AccountStatus.PENDING)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class DirectorRequesterRejectionTC189Tests(TestCase):
    """TC-189 / FR-054: Unit Director rejects pending requester with mandatory 1..300 char reason."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Nursing")
        self.dir_pass = "Dir#189!Pass"
        self.req_pass = "Req#189!Pass"
        self.director = UserAccount.objects.create(
            login_id="DIR-189",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hash_passcode(self.dir_pass),
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.pending = UserAccount.objects.create(
            login_id="DREQ-189",
            given_name="Jose",
            family_name="Garcia",
            passcode_hash=hash_passcode(self.req_pass),
            role=UserAccount.Role.REQUESTER,
            affiliation="Faculty",
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
            office=self.office,
        )
        self.client.post(
            reverse("director:login"),
            data={"login_id": self.director.login_id, "passcode": self.dir_pass},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_director_reject_validates_reason_and_saves_audit(self) -> None:
        bad = self.client.post(
            reverse("director:requester_reject", kwargs={"user_id": self.pending.user_id}),
            data={"rejection_reason": "   "},
            secure=True,
        )
        self.assertEqual(bad.status_code, 400)
        self.pending.refresh_from_db()
        self.assertEqual(self.pending.account_status, UserAccount.AccountStatus.PENDING)

        reason = "Account applicant is not a faculty or staff employee."
        ok = self.client.post(
            reverse("director:requester_reject", kwargs={"user_id": self.pending.user_id}),
            data={"rejection_reason": reason},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(ok.status_code, 200)
        self.pending.refresh_from_db()
        self.assertEqual(self.pending.account_status, UserAccount.AccountStatus.REJECTED)
        self.assertEqual(self.pending.rejection_reason, reason)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.director,
                action=AuditLogEntry.Action.DIRECTOR_DECISION,
                old_value=UserAccount.AccountStatus.PENDING,
                new_value=UserAccount.AccountStatus.REJECTED,
                reason=reason,
            ).exists()
        )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class DirectorPhase3TriageTC211Tests(TestCase):
    """TC-211 / FR-076: Phase 3 triage, 17 categories, working-day SLA calculation, In Charge auto-fill, and RBAC."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")
        self.passcode = "Dir#211!Pass"
        hashed = hash_passcode(self.passcode)
        self.director = UserAccount.objects.create(
            login_id="DIR-211",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.sup = UserAccount.objects.create(
            login_id="SUP-211",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.sec = UserAccount.objects.create(
            login_id="SEC-211",
            given_name="Lorna",
            family_name="Cruz",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.fms = Unit.objects.create(
            name="Facilities Maintenance and Services",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS standard form.",
            supervisor=self.sup,
            secretary=self.sec,
        )
        self.sup.unit = self.fms
        self.sup.save(update_fields=["unit"])
        self.sec.unit = self.fms
        self.sec.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="REQ-211",
            given_name="Clara",
            family_name="Santos",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        # Submitted Friday 2026-12-18 10:00 Asia/Manila -> +2 working days (Red) = Tuesday 2026-12-22 10:00 Asia/Manila
        self.friday_submit = datetime(2026, 12, 18, 10, 0, tzinfo=MANILA_TZ)
        self.sr = ServiceRequest.objects.create(
            request_number="SR-2026-02111",
            details="Exposed electrical wiring near laboratory workbench.",
            room_number="205",
            status=ServiceRequest.Status.SUBMITTED,
            submitted_at=self.friday_submit,
            requester=self.requester,
            office=self.office,
            building=self.building,
        )
        self.client.post(
            reverse("director:login"),
            data={"login_id": self.director.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_seventeen_categories_working_day_sla_and_routing_persist_and_notify(self) -> None:
        self.assertEqual(len(TRIAGE_CATEGORY_CHOICES), 17)
        # Working-day math skips Saturday & Sunday across all 4 SLA tiers
        self.assertEqual(
            calculate_target_completion(self.friday_submit, PriorityLevel.RED),
            datetime(2026, 12, 22, 10, 0, tzinfo=MANILA_TZ),
        )
        self.assertEqual(
            calculate_target_completion(self.friday_submit, PriorityLevel.ORANGE),
            datetime(2026, 12, 25, 10, 0, tzinfo=MANILA_TZ),
        )
        self.assertEqual(
            calculate_target_completion(self.friday_submit, PriorityLevel.YELLOW),
            datetime(2027, 1, 1, 10, 0, tzinfo=MANILA_TZ),
        )

        queue_resp = self.client.get(reverse("director:triage_queue"), secure=True)
        self.assertEqual(queue_resp.status_code, 200)
        q_html = queue_resp.content.decode("utf-8")
        for _, cat_label in TRIAGE_CATEGORY_CHOICES:
            self.assertIn(cat_label, q_html)

        resp = self.client.post(
            reverse("director:triage_route", kwargs={"request_id": self.sr.request_id}),
            data={
                "request_type": ServiceRequest.RequestType.MAINTENANCE_OPERATIONS,
                "triage_category": ServiceRequest.Category.ELECTRICAL,
                "priority_level": PriorityLevel.RED,
                "unit": self.fms.unit_id,
                "other_unit_contact": "",
            },
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.sr.refresh_from_db()
        self.assertEqual(self.sr.status, ServiceRequest.Status.ROUTED)
        self.assertEqual(self.sr.request_type, ServiceRequest.RequestType.MAINTENANCE_OPERATIONS)
        self.assertEqual(self.sr.triage_category, ServiceRequest.Category.ELECTRICAL)
        self.assertEqual(self.sr.triage_priority, PriorityLevel.RED)
        self.assertEqual(self.sr.unit_id, self.fms.unit_id)
        self.assertEqual(self.sr.routed_by_id, self.director.user_id)
        self.assertEqual(self.sr.in_charge_name, "Ramon Bautista")
        self.assertIsNotNone(self.sr.triaged_at)
        self.assertEqual(
            self.sr.target_completion_at.astimezone(MANILA_TZ),
            datetime(2026, 12, 22, 10, 0, tzinfo=MANILA_TZ),
        )
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.director,
                request=self.sr,
                action=AuditLogEntry.Action.TRIAGE_ROUTING,
            ).exists()
        )
        self.assertTrue(Notification.objects.filter(user=self.sec, request=self.sr).exists())

    def test_missing_triage_fields_rejected_with_400_aria_and_audit_rollback(self) -> None:
        bad = self.client.post(
            reverse("director:triage_route", kwargs={"request_id": self.sr.request_id}),
            data={
                "request_type": "",
                "triage_category": "",
                "priority_level": "",
                "unit": "",
            },
            secure=True,
        )
        self.assertEqual(bad.status_code, 400)
        bad_html = bad.content.decode("utf-8")
        self.assertIn('aria-invalid="true"', bad_html)
        self.sr.refresh_from_db()
        self.assertEqual(self.sr.status, ServiceRequest.Status.SUBMITTED)
        self.assertIsNone(self.sr.unit_id)

        # Atomic rollback if audit write fails
        with patch("director.services.AuditLogEntry.objects.create", side_effect=DatabaseError("audit down")):
            fail = self.client.post(
                reverse("director:triage_route", kwargs={"request_id": self.sr.request_id}),
                data={
                    "request_type": ServiceRequest.RequestType.MAINTENANCE_OPERATIONS,
                    "triage_category": ServiceRequest.Category.ELECTRICAL,
                    "priority_level": PriorityLevel.ORANGE,
                    "unit": self.fms.unit_id,
                },
                secure=True,
            )
        self.assertEqual(fail.status_code, 500)
        self.sr.refresh_from_db()
        self.assertEqual(self.sr.status, ServiceRequest.Status.SUBMITTED)
        self.assertIsNone(self.sr.unit_id)

        # Unit staff and Requester blocked from /director/triage/
        for forbidden_user in (self.sup, self.requester):
            self.client.logout()
            self.client.post(
                reverse("core:login"),
                data={"login_id": forbidden_user.login_id, "passcode": self.passcode},
                secure=True,
            )
            denied = self.client.get(reverse("director:triage_queue"), secure=True)
            self.assertEqual(denied.status_code, 403)
            self.assertEqual(denied.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class DirectorOtherUnitsTabTC212Tests(TestCase):
    """TC-212 / FR-077: Routing to non-FMS Other Units tab, manual point-of-contact fallback, HTMX filters, and FMS exclusion."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Computer Studies")
        self.building = Building.objects.create(name="MT Building")
        self.passcode = "Dir#212!Pass"
        hashed = hash_passcode(self.passcode)
        self.director = UserAccount.objects.create(
            login_id="DIR-212",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.ems_sup = UserAccount.objects.create(
            login_id="SUP-EMS",
            given_name="Arturo",
            family_name="Lim",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.ems_unit = Unit.objects.create(
            name="Electrical and Mechanical Services (EMS)",
            supervision_group=Unit.SupervisionGroup.OTHER_UNITS,
            request_form_details="External EMS scope.",
            supervisor=self.ems_sup,
        )
        self.ems_sup.unit = self.ems_unit
        self.ems_sup.save(update_fields=["unit"])

        # External unit with NO directory supervisor assigned (supervisor=None)
        self.ctsso_unit = Unit.objects.create(
            name="Campus Traffic, Security and Safety Office (CTSSO)",
            supervision_group=Unit.SupervisionGroup.OTHER_UNITS,
            request_form_details="Campus security and safety.",
            supervisor=None,
        )
        self.requester = UserAccount.objects.create(
            login_id="REQ-212",
            given_name="Liza",
            family_name="Mendoza",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.sr1 = ServiceRequest.objects.create(
            request_number="SR-2026-02121",
            details="Generator transfer switch inspection after brownout.",
            room_number="101",
            status=ServiceRequest.Status.SUBMITTED,
            submitted_at=datetime(2026, 12, 21, 9, 0, tzinfo=MANILA_TZ),
            requester=self.requester,
            office=self.office,
            building=self.building,
        )
        self.sr2 = ServiceRequest.objects.create(
            request_number="SR-2026-02122",
            details="Broken perimeter CCTV bracket outside MT Building.",
            room_number="Gate 2",
            status=ServiceRequest.Status.SUBMITTED,
            submitted_at=datetime(2026, 12, 21, 10, 0, tzinfo=MANILA_TZ),
            requester=self.requester,
            office=self.office,
            building=self.building,
        )
        self.client.post(
            reverse("director:login"),
            data={"login_id": self.director.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_empty_other_units_tab_and_routing_with_directory_or_manual_in_charge(self) -> None:
        # Empty state before any Other Units routing
        empty_resp = self.client.get(reverse("director:other_units"), secure=True)
        self.assertEqual(empty_resp.status_code, 200)
        self.assertIn("No requests routed to Other Units", empty_resp.content.decode("utf-8"))

        # 1) Route sr1 to EMS (has directory supervisor Arturo Lim)
        r1 = self.client.post(
            reverse("director:triage_route", kwargs={"request_id": self.sr1.request_id}),
            data={
                "request_type": ServiceRequest.RequestType.MAINTENANCE_OPERATIONS,
                "triage_category": ServiceRequest.Category.MECHANICAL,
                "priority_level": PriorityLevel.ORANGE,
                "unit": self.ems_unit.unit_id,
                "other_unit_contact": "",
            },
            secure=True,
        )
        self.assertEqual(r1.status_code, 302)
        self.sr1.refresh_from_db()
        self.assertEqual(self.sr1.status, ServiceRequest.Status.ROUTED)
        self.assertEqual(self.sr1.in_charge_name, "Arturo Lim")

        # 2) Route sr2 to CTSSO (no directory supervisor) WITHOUT manual contact -> rejected (400)
        r2_bad = self.client.post(
            reverse("director:triage_route", kwargs={"request_id": self.sr2.request_id}),
            data={
                "request_type": ServiceRequest.RequestType.MAINTENANCE_OPERATIONS,
                "triage_category": ServiceRequest.Category.SECURITY_SAFETY,
                "priority_level": PriorityLevel.RED,
                "unit": self.ctsso_unit.unit_id,
                "other_unit_contact": "   ",
            },
            secure=True,
        )
        self.assertEqual(r2_bad.status_code, 400)
        self.assertIn("Please enter a point-of-contact name for this unit.", r2_bad.content.decode("utf-8"))
        self.sr2.refresh_from_db()
        self.assertEqual(self.sr2.status, ServiceRequest.Status.SUBMITTED)

        # 3) Route sr2 to CTSSO WITH manual point-of-contact -> succeeds
        r2_ok = self.client.post(
            reverse("director:triage_route", kwargs={"request_id": self.sr2.request_id}),
            data={
                "request_type": ServiceRequest.RequestType.MAINTENANCE_OPERATIONS,
                "triage_category": ServiceRequest.Category.SECURITY_SAFETY,
                "priority_level": PriorityLevel.RED,
                "unit": self.ctsso_unit.unit_id,
                "other_unit_contact": "Chief Noel Navarro (CTSSO)",
            },
            secure=True,
        )
        self.assertEqual(r2_ok.status_code, 302)
        self.sr2.refresh_from_db()
        self.assertEqual(self.sr2.status, ServiceRequest.Status.ROUTED)
        self.assertEqual(self.sr2.in_charge_name, "Chief Noel Navarro (CTSSO)")

        # Verify both appear in /director/other-units/ with unit, In Charge, priority, and UTC+08:00 targetCompletion
        tab = self.client.get(reverse("director:other_units"), secure=True)
        self.assertEqual(tab.status_code, 200)
        tab_html = tab.content.decode("utf-8")
        self.assertIn("SR-2026-02121", tab_html)
        self.assertIn("Arturo Lim", tab_html)
        self.assertIn("SR-2026-02122", tab_html)
        self.assertIn("Chief Noel Navarro (CTSSO)", tab_html)
        self.assertIn("(UTC+08:00)", tab_html)

        # Verify HTMX filtering by priority
        htmx_red = self.client.get(
            reverse("director:other_units") + "?priority=Red",
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(htmx_red.status_code, 200)
        red_html = htmx_red.content.decode("utf-8")
        self.assertNotIn("<!DOCTYPE html>", red_html)
        self.assertIn("SR-2026-02122", red_html)
        self.assertNotIn("SR-2026-02121", red_html)

        # Verify Other Units items are excluded from IF-013 FMS unit incoming queue
        self.client.logout()
        self.client.post(
            reverse("unit:login"),
            data={"login_id": self.ems_sup.login_id, "passcode": self.passcode},
            secure=True,
        )
        unit_dash = self.client.get(reverse("unit:dashboard"), secure=True).content.decode("utf-8")
        self.assertNotIn("SR-2026-02121", unit_dash)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class DirectorEscalateToVPATC213Tests(TestCase):
    """TC-213 / FR-078: Unit Director escalation to VPA with mandatory note, VPA notification, and atomic rollback."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")
        self.passcode = "Dir#213!Pass"
        hashed = hash_passcode(self.passcode)
        self.vpa1 = UserAccount.objects.create(
            login_id="VPA-213A",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hashed,
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.vpa2 = UserAccount.objects.create(
            login_id="VPA-213B",
            given_name="Carlos",
            family_name="Santos",
            passcode_hash=hashed,
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.director = UserAccount.objects.create(
            login_id="DIR-213",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.sup = UserAccount.objects.create(
            login_id="SUP-213",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.sup,
        )
        self.sup.unit = self.unit
        self.sup.save(update_fields=["unit"])
        self.requester = UserAccount.objects.create(
            login_id="REQ-213",
            given_name="Clara",
            family_name="Lim",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        # 1) SUBMITTED request in Director triage queue
        self.sr_triage = ServiceRequest.objects.create(
            request_number="SR-2026-02131",
            details="Major roof truss reinforcement requiring capital policy guidance.",
            room_number="Roof",
            status=ServiceRequest.Status.SUBMITTED,
            requester=self.requester,
            office=self.office,
            building=self.building,
        )
        # 2) Unit-escalated request+task in /director/approvals/
        self.sr_esc = ServiceRequest.objects.create(
            request_number="SR-2026-02132",
            details="Substation transformer replacement impacting campus power.",
            room_number="Vault 1",
            status=ServiceRequest.Status.FOR_APPROVAL,
            escalation_level=EscalationLevel.DIRECTOR,
            escalation_reason="Requires outage window approval.",
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.task_esc = Task.objects.create(
            description="Replace main 500kVA transformer",
            priority_level=PriorityLevel.RED,
            planned_start=datetime(2026, 12, 29, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 12, 30, 17, 0, tzinfo=MANILA_TZ),
            status=Task.Status.AWAITING_APPROVAL,
            escalation_level=EscalationLevel.DIRECTOR,
            escalation_reason="Requires outage window approval.",
            request=self.sr_esc,
        )
        self.client.post(
            reverse("director:login"),
            data={"login_id": self.director.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_empty_or_oversized_note_cancelled_without_mutation(self) -> None:
        for bad_note in ("", "   ", "x" * 501):
            with self.subTest(note_len=len(bad_note)):
                resp = self.client.post(
                    reverse("director:escalate_to_vpa", kwargs={"request_id": self.sr_triage.request_id}),
                    data={"escalation_note": bad_note, "surface": "triage"},
                    headers={"HX-Request": "true"},
                    secure=True,
                )
                self.assertEqual(resp.status_code, 400)
                self.sr_triage.refresh_from_db()
                self.assertEqual(self.sr_triage.status, ServiceRequest.Status.SUBMITTED)
                self.assertEqual(self.sr_triage.escalation_level, EscalationLevel.NONE)
                self.assertEqual(Notification.objects.count(), 0)

    def test_escalate_from_triage_and_approvals_updates_levels_audits_and_notifies_all_vpas(self) -> None:
        note1 = "Needs VPA policy decision on external structural engineering consultancy."
        r1 = self.client.post(
            reverse("director:escalate_to_vpa", kwargs={"request_id": self.sr_triage.request_id}),
            data={"escalation_note": note1, "surface": "triage"},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(r1.status_code, 200)
        self.sr_triage.refresh_from_db()
        self.assertEqual(self.sr_triage.status, ServiceRequest.Status.FOR_APPROVAL)
        self.assertEqual(self.sr_triage.escalation_level, EscalationLevel.VPA)
        self.assertEqual(self.sr_triage.escalation_reason, note1)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.director,
                request=self.sr_triage,
                action=AuditLogEntry.Action.MANUAL_ESCALATION,
            ).exists()
        )
        self.assertTrue(Notification.objects.filter(user=self.vpa1, request=self.sr_triage).exists())
        self.assertTrue(Notification.objects.filter(user=self.vpa2, request=self.sr_triage).exists())

        # Escalate unit-escalated request+task from /director/approvals/
        note2 = "Campus-wide power shutdown requires VPA executive sign-off."
        r2 = self.client.post(
            reverse("director:escalate_to_vpa", kwargs={"request_id": self.sr_esc.request_id}),
            data={"escalation_note": note2, "surface": "approvals"},
            secure=True,
        )
        self.assertEqual(r2.status_code, 302)
        self.sr_esc.refresh_from_db()
        self.task_esc.refresh_from_db()
        self.assertEqual(self.sr_esc.escalation_level, EscalationLevel.VPA)
        self.assertEqual(self.sr_esc.status, ServiceRequest.Status.FOR_APPROVAL)
        self.assertEqual(self.task_esc.escalation_level, EscalationLevel.VPA)
        self.assertEqual(self.task_esc.status, Task.Status.AWAITING_APPROVAL)
        self.assertEqual(self.task_esc.escalation_reason, note2)

        # Visible in VPA approvals queue
        self.client.logout()
        self.client.post(
            reverse("vpa:login"),
            data={"login_id": self.vpa1.login_id, "passcode": self.passcode},
            secure=True,
        )
        vpa_approvals = self.client.get(reverse("vpa:approvals"), secure=True).content.decode("utf-8")
        self.assertIn("SR-2026-02131", vpa_approvals)
        self.assertIn("SR-2026-02132", vpa_approvals)

    def test_notification_or_audit_failure_rolls_back_escalation_atomically(self) -> None:
        with patch("core.approvals.Notification.objects.create", side_effect=DatabaseError("notif fail")):
            fail = self.client.post(
                reverse("director:escalate_to_vpa", kwargs={"request_id": self.sr_triage.request_id}),
                data={"escalation_note": "Should roll back on notification failure.", "surface": "triage"},
                secure=True,
            )
        self.assertEqual(fail.status_code, 500)
        self.sr_triage.refresh_from_db()
        self.assertEqual(self.sr_triage.status, ServiceRequest.Status.SUBMITTED)
        self.assertEqual(self.sr_triage.escalation_level, EscalationLevel.NONE)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class DirectorEscalatedDeclineTC183Tests(TestCase):
    """TC-183 / FR-048: Unit Director declines escalated FOR APPROVAL request-task with mandatory reason."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Dir#183!Pass"
        hashed = hash_passcode(self.passcode)
        self.director = UserAccount.objects.create(
            login_id="DIR-183",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.secretary = UserAccount.objects.create(
            login_id="SEC-183",
            given_name="Lorna",
            family_name="Cruz",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS Decline Test",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.secretary,
            secretary=self.secretary,
        )
        self.secretary.unit = self.unit
        self.secretary.save(update_fields=["unit"])

        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")
        self.requester = UserAccount.objects.create(
            login_id="REQ-183",
            given_name="Paolo",
            family_name="Lim",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.sr = ServiceRequest.objects.create(
            request_number="SR-2026-18301",
            source=ServiceRequest.Source.WEB,
            room_number="304",
            details="Custom structural partition tear-down in lab 304.",
            status=ServiceRequest.Status.FOR_APPROVAL,
            triage_category=ServiceRequest.Category.STRUCTURAL,
            triage_priority=PriorityLevel.ORANGE,
            escalation_level=EscalationLevel.DIRECTOR,
            escalation_reason="Requires structural clearance before wall removal.",
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Remove non-load-bearing wall partition.",
            priority_level=PriorityLevel.ORANGE,
            planned_start=datetime(2026, 5, 6, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 7, 17, 0, tzinfo=MANILA_TZ),
            status=Task.Status.AWAITING_APPROVAL,
            escalation_level=EscalationLevel.DIRECTOR,
            escalation_reason="Requires structural clearance before wall removal.",
            request=self.sr,
        )
        self.client.post(
            reverse("director:login"),
            data={"login_id": self.director.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_empty_or_oversized_decline_reason_rejected_with_400(self) -> None:
        url = reverse("director:escalated_decline", kwargs={"request_id": self.sr.request_id})
        for bad_reason in ("", "   ", "r" * 501):
            with self.subTest(reason_len=len(bad_reason)):
                resp = self.client.post(
                    url,
                    data={"decline_reason": bad_reason},
                    headers={"HX-Request": "true"},
                    secure=True,
                )
                self.assertEqual(resp.status_code, 400)
                self.sr.refresh_from_db()
                self.task.refresh_from_db()
                self.assertEqual(self.sr.status, ServiceRequest.Status.FOR_APPROVAL)
                self.assertEqual(self.task.status, Task.Status.AWAITING_APPROVAL)
                self.assertEqual(Notification.objects.count(), 0)

    def test_valid_decline_discards_task_hides_from_unit_preserves_db_and_notifies_secretary(self) -> None:
        url = reverse("director:escalated_decline", kwargs={"request_id": self.sr.request_id})
        reason = "Load-bearing beam confirmed in wall; renovation prohibited under building code."
        resp = self.client.post(
            url,
            data={"decline_reason": reason},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.sr.refresh_from_db()
        self.task.refresh_from_db()
        self.assertEqual(self.sr.status, ServiceRequest.Status.DECLINED)
        self.assertEqual(self.sr.decline_reason, reason)
        self.assertEqual(self.sr.escalation_level, EscalationLevel.NONE)
        self.assertEqual(self.task.status, Task.Status.DISCARDED)
        self.assertEqual(self.task.escalation_level, EscalationLevel.NONE)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.director,
                request=self.sr,
                action=AuditLogEntry.Action.DIRECTOR_DECISION,
                reason=reason,
            ).exists()
        )
        self.assertTrue(
            Notification.objects.filter(
                user=self.secretary,
                request=self.sr,
            ).exists()
        )

        # Hidden from IF-013 Unit Secretary active queue (FR-062, BR-32), but notification visible
        self.client.logout()
        self.client.post(
            reverse("unit:login"),
            data={"login_id": self.secretary.login_id, "passcode": self.passcode},
            secure=True,
        )
        unit_dash = self.client.get(reverse("unit:dashboard"), secure=True)
        self.assertEqual(unit_dash.status_code, 200)
        self.assertEqual(unit_dash.context["request_count"], 0)
        self.assertEqual(len(unit_dash.context["tasks"]), 0)

        # Still preserved in DB and visible to Requester (NFR-016)
        self.client.logout()
        self.client.post(
            reverse("requester:login"),
            data={"login_id": self.requester.login_id, "passcode": self.passcode},
            secure=True,
        )
        req_dash = self.client.get(reverse("requester:dashboard"), secure=True).content.decode("utf-8")
        self.assertIn("SR-2026-18301", req_dash)
        self.assertIn("Declined", req_dash)

    def test_vpa_escalated_item_blocked_for_director_and_audit_failure_rolls_back(self) -> None:
        url = reverse("director:escalated_decline", kwargs={"request_id": self.sr.request_id})
        with patch("core.approvals.AuditLogEntry.objects.create", side_effect=DatabaseError("audit down")):
            fail = self.client.post(url, data={"decline_reason": "Valid reason"}, secure=True)
        self.assertEqual(fail.status_code, 500)
        self.sr.refresh_from_db()
        self.task.refresh_from_db()
        self.assertEqual(self.sr.status, ServiceRequest.Status.FOR_APPROVAL)
        self.assertEqual(self.task.status, Task.Status.AWAITING_APPROVAL)

        # Once escalated to VPA, Unit Director gets 409
        self.sr.escalation_level = EscalationLevel.VPA
        self.sr.save(update_fields=["escalation_level"])
        conflict = self.client.post(url, data={"decline_reason": "Try decline VPA item"}, secure=True)
        self.assertEqual(conflict.status_code, 409)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class DirectorEscalatedApproveTC185Tests(TestCase):
    """TC-185 / FR-050: Unit Director approves escalated FOR APPROVAL request-task."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Dir#185!Pass"
        hashed = hash_passcode(self.passcode)
        self.director = UserAccount.objects.create(
            login_id="DIR-185",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.secretary = UserAccount.objects.create(
            login_id="SEC-185",
            given_name="Lorna",
            family_name="Cruz",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS Approve Test",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.secretary,
            secretary=self.secretary,
        )
        self.secretary.unit = self.unit
        self.secretary.save(update_fields=["unit"])

        self.office = Office.objects.create(name="University Library")
        self.building = Building.objects.create(name="Henry Luce III Library")
        self.requester = UserAccount.objects.create(
            login_id="REQ-185",
            given_name="Ana",
            family_name="Gomez",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.sr = ServiceRequest.objects.create(
            request_number="SR-2026-18501",
            source=ServiceRequest.Source.WEB,
            room_number="201",
            details="Main reading hall breaker upgrade during exam week.",
            status=ServiceRequest.Status.FOR_APPROVAL,
            triage_category=ServiceRequest.Category.ELECTRICAL,
            triage_priority=PriorityLevel.RED,
            escalation_level=EscalationLevel.DIRECTOR,
            escalation_reason="Requires 2-hour reading hall power outage approval.",
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Replace 100A molded case circuit breaker.",
            priority_level=PriorityLevel.RED,
            planned_start=datetime(2026, 5, 8, 6, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 8, 8, 0, tzinfo=MANILA_TZ),
            status=Task.Status.AWAITING_APPROVAL,
            escalation_level=EscalationLevel.DIRECTOR,
            escalation_reason="Requires 2-hour reading hall power outage approval.",
            request=self.sr,
        )
        self.client.post(
            reverse("director:login"),
            data={"login_id": self.director.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_db_failure_rolls_back_and_displays_exact_approval_not_saved_message(self) -> None:
        url = reverse("director:escalated_approve", kwargs={"request_id": self.sr.request_id})
        with patch("core.approvals.AuditLogEntry.objects.create", side_effect=DatabaseError("db write fail")):
            resp = self.client.post(url, headers={"HX-Request": "true"}, secure=True)
        self.assertEqual(resp.status_code, 500)
        self.assertIn("Approval not saved. Try again.", resp.content.decode("utf-8"))
        self.sr.refresh_from_db()
        self.task.refresh_from_db()
        self.assertEqual(self.sr.status, ServiceRequest.Status.FOR_APPROVAL)
        self.assertEqual(self.task.status, Task.Status.AWAITING_APPROVAL)
        self.assertEqual(Notification.objects.count(), 0)

    def test_valid_approve_releases_task_to_pending_audits_and_notifies_secretary(self) -> None:
        url = reverse("director:escalated_approve", kwargs={"request_id": self.sr.request_id})
        resp = self.client.post(url, secure=True)
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], reverse("director:approvals"))
        self.sr.refresh_from_db()
        self.task.refresh_from_db()
        self.assertEqual(self.sr.status, ServiceRequest.Status.PROCESSED)
        self.assertEqual(self.sr.escalation_level, EscalationLevel.NONE)
        self.assertEqual(self.task.status, Task.Status.PENDING)
        self.assertEqual(self.task.escalation_level, EscalationLevel.NONE)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.director,
                request=self.sr,
                action=AuditLogEntry.Action.DIRECTOR_DECISION,
            ).exists()
        )
        self.assertTrue(
            Notification.objects.filter(
                user=self.secretary,
                request=self.sr,
            ).exists()
        )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class DirectorApprovalsScreenTC187Tests(TestCase):
    """TC-187 / FR-052: Shared IF-011 Approvals screen on Unit Director portal (zero PII on escalated tasks)."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Dir#187!Pass"
        hashed = hash_passcode(self.passcode)
        self.director = UserAccount.objects.create(
            login_id="DIR-187",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.sup = UserAccount.objects.create(
            login_id="SUP-187",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS Approvals Screen Unit",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.sup,
        )
        self.sup.unit = self.unit
        self.sup.save(update_fields=["unit"])
        self.office = Office.objects.create(name="Registrar Office")
        self.building = Building.objects.create(name="Weston Hall")
        self.requester = UserAccount.objects.create(
            login_id="REQ-PII-187",
            given_name="SecretRequester",
            family_name="PrivateName",
            affiliation="SecretAffiliation187",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.client.post(
            reverse("director:login"),
            data={"login_id": self.director.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_empty_state_and_populated_approvals_screen_without_legacy_sections_or_pii(self) -> None:
        # 1) Empty state renders cleanly
        empty_resp = self.client.get(reverse("director:approvals"), secure=True)
        self.assertEqual(empty_resp.status_code, 200)
        empty_html = empty_resp.content.decode("utf-8")
        self.assertIn("No escalated requests awaiting approval", empty_html)
        self.assertIn("No pending requester registrations", empty_html)
        self.assertNotIn("Over-budget", empty_html)
        self.assertNotIn("Overtime", empty_html)

        # 2) Populate Director-level escalation, VPA-level escalation, and pending requester
        sr_dir = ServiceRequest.objects.create(
            request_number="SR-2026-18701",
            source=ServiceRequest.Source.WEB,
            room_number="108",
            details="Air-handling duct modification.",
            status=ServiceRequest.Status.FOR_APPROVAL,
            triage_category=ServiceRequest.Category.MECHANICAL,
            triage_priority=PriorityLevel.RED,
            escalation_level=EscalationLevel.DIRECTOR,
            escalation_reason="Ceiling opening affects adjacent lecture room schedule.",
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit,
        )
        Task.objects.create(
            description="Modify supply duct branch above Room 108.",
            priority_level=PriorityLevel.RED,
            planned_start=datetime(2026, 5, 11, 8, 30, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 11, 16, 0, tzinfo=MANILA_TZ),
            status=Task.Status.AWAITING_APPROVAL,
            escalation_level=EscalationLevel.DIRECTOR,
            escalation_reason="Ceiling opening affects adjacent lecture room schedule.",
            request=sr_dir,
        )
        ServiceRequest.objects.create(
            request_number="SR-2026-18799",
            source=ServiceRequest.Source.WEB,
            room_number="210",
            details="Already escalated to VPA.",
            status=ServiceRequest.Status.FOR_APPROVAL,
            triage_priority=PriorityLevel.BLUE,
            escalation_level=EscalationLevel.VPA,
            escalation_reason="VPA-only escalation.",
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit,
        )
        UserAccount.objects.create(
            login_id="PEND-187",
            given_name="PendingApplicant",
            family_name="FacultyMember",
            passcode_hash=hash_passcode(self.passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
            office=self.office,
        )

        pop_resp = self.client.get(reverse("director:approvals"), secure=True)
        self.assertEqual(pop_resp.status_code, 200)
        html = pop_resp.content.decode("utf-8")
        self.assertIn("SR-2026-18701", html)
        self.assertNotIn("SR-2026-18799", html)
        self.assertIn("Ceiling opening affects adjacent lecture room schedule.", html)
        self.assertIn("Red · 1–2 days", html)
        self.assertIn("UTC+08:00", html)
        self.assertIn("PendingApplicant FacultyMember", html)
        # Zero requester PII leak on escalated task row (NFR-016)
        self.assertNotIn("SecretRequester", html)
        self.assertNotIn("PrivateName", html)
        self.assertNotIn("REQ-PII-187", html)
        self.assertNotIn("SecretAffiliation187", html)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class DirectorMonitoringDashboardTC215Tests(TestCase):
    """TC-215 / FR-080: Unit Director Monitoring Dashboard (/director/ & /director/units/<id>/), Other Units summary, zero crew PII."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Dir#215!Pass"
        hashed = hash_passcode(self.passcode)
        self.director = UserAccount.objects.create(
            login_id="DIR-215",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.sup = UserAccount.objects.create(
            login_id="SUP-215",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_fms = Unit.objects.create(
            name="FMS Supervised Unit 215",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.sup,
        )
        self.unit_empty = Unit.objects.create(
            name="FMS Empty Supervised 215",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="Empty form.",
            supervisor=self.sup,
        )
        self.unit_other = Unit.objects.create(
            name="EMC Other Unit 215",
            supervision_group=Unit.SupervisionGroup.OTHER_UNITS,
            request_form_details="EMC form.",
            supervisor=None,
        )
        self.sup.unit = self.unit_fms
        self.sup.save(update_fields=["unit"])

        self.office = Office.objects.create(name="College of Arts")
        self.building = Building.objects.create(name="Roblee Hall")
        self.requester = UserAccount.objects.create(
            login_id="REQ-215",
            given_name="PrivateReqGiven",
            family_name="PrivateReqFamily",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.client.post(
            reverse("director:login"),
            data={"login_id": self.director.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_director_dashboard_and_unit_drilldown_kpis_other_units_empty_state_and_zero_crew_pii(self) -> None:
        from core.models import CrewMember, TaskAssignment

        # Empty unit drilldown renders cleanly
        empty_resp = self.client.get(
            reverse("director:unit_view", kwargs={"unit_id": self.unit_empty.unit_id}),
            secure=True,
        )
        self.assertEqual(empty_resp.status_code, 200)
        self.assertIn("No tasks recorded for this unit yet.", empty_resp.content.decode("utf-8"))

        # Populate supervised FMS task + crew assignment + Other Units routed request
        crew = CrewMember.objects.create(
            given_name="ConfidentialCrewGiven",
            family_name="ConfidentialCrewSurname",
            maintenance_level=3,
            status=CrewMember.Status.OCCUPIED,
            unit=self.unit_fms,
        )
        sr_fms = ServiceRequest.objects.create(
            request_number="SR-2026-21501",
            source=ServiceRequest.Source.WEB,
            room_number="105",
            details="Repair lecture hall main breaker.",
            status=ServiceRequest.Status.PROCESSED,
            triage_priority=PriorityLevel.RED,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit_fms,
        )
        t_fms = Task.objects.create(
            description="Replace 100A lecture hall breaker.",
            priority_level=PriorityLevel.RED,
            planned_start=datetime(2026, 5, 11, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 11, 17, 0, tzinfo=MANILA_TZ),
            actual_start=datetime(2026, 5, 11, 8, 30, tzinfo=MANILA_TZ),
            actual_finish=datetime(2026, 5, 13, 8, 30, tzinfo=MANILA_TZ),
            actual_duration_days="2.00",
            delay_days=3,
            satisfaction_rating=4,
            status=Task.Status.CONFIRMED,
            request=sr_fms,
        )
        TaskAssignment.objects.create(task=t_fms, crew=crew)

        ServiceRequest.objects.create(
            request_number="SR-2026-21502",
            source=ServiceRequest.Source.WEB,
            room_number="STUDIO",
            details="Projector calibration routed to EMC.",
            status=ServiceRequest.Status.ROUTED,
            triage_priority=PriorityLevel.YELLOW,
            other_unit_contact="EMC Lead",
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit_other,
        )

        dash_resp = self.client.get(reverse("director:dashboard"), secure=True)
        self.assertEqual(dash_resp.status_code, 200)
        dash_html = dash_resp.content.decode("utf-8")
        self.assertIn("FMS Supervised Unit 215", dash_html)
        self.assertIn("EMC Other Unit 215", dash_html)
        self.assertIn("3.0", dash_html)
        self.assertIn("4.0 / 5", dash_html)
        self.assertNotIn("ConfidentialCrewGiven", dash_html)
        self.assertNotIn("ConfidentialCrewSurname", dash_html)

        unit_resp = self.client.get(
            reverse("director:unit_view", kwargs={"unit_id": self.unit_fms.unit_id}),
            secure=True,
        )
        self.assertEqual(unit_resp.status_code, 200)
        unit_html = unit_resp.content.decode("utf-8")
        self.assertIn("SR-2026-21501", unit_html)
        self.assertIn("UTC+08:00", unit_html)
        self.assertIn("4 / 5", unit_html)
        self.assertNotIn("ConfidentialCrewGiven", unit_html)
        self.assertNotIn("ConfidentialCrewSurname", unit_html)
        self.assertNotIn("PrivateReqGiven", unit_html)
        self.assertNotIn("PrivateReqFamily", unit_html)

        # Unit Staff & Requester blocked with 403
        for actor in (self.sup, self.requester):
            self.client.logout()
            self.client.post(
                reverse("core:login"),
                data={"login_id": actor.login_id, "passcode": self.passcode},
                secure=True,
            )
            r = self.client.get(reverse("director:unit_view", kwargs={"unit_id": self.unit_fms.unit_id}), secure=True)
            self.assertEqual(r.status_code, 403)
