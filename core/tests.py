"""Unit tests for the 11-entity SRS data schema (DR-001 to DR-088, FR-041, BR-17)."""

from datetime import date
from decimal import Decimal

from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.db.models import ProtectedError
from django.http import HttpRequest, HttpResponse
from django.test import TestCase, override_settings
from django.urls import reverse

from core.auth import ACCESS_DENIED_MESSAGE, hash_passcode, role_required
from core.models import (
    AuditLogEntry,
    Building,
    CrewMember,
    Notification,
    Office,
    PlumbingArea,
    RequestPhoto,
    ServiceRequest,
    Task,
    TaskAssignment,
    Unit,
    UserAccount,
)


class SchemaConstraintsAndProtectTests(TestCase):
    """Verify field validators, DB check constraints, and PROTECT immutability."""

    def setUp(self) -> None:
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(
            name="Engineering Building",
            plumbing_area=PlumbingArea.A,
        )
        self.supervisor = UserAccount.objects.create(
            login_id="sup001",
            full_name="Juan Dela Cruz",
            passcode_hash="pbkdf2_sha256$dummy$salt$hash",
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
        )
        self.requester = UserAccount.objects.create(
            login_id="req001",
            full_name="Maria Santos-Reyes",
            passcode_hash="pbkdf2_sha256$dummy$salt$hash",
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            office=self.office,
        )
        self.unit = Unit.objects.create(
            name="Building and Grounds Maintenance",
            request_form_details="Standard maintenance intake form.",
            supervisor=self.supervisor,
        )
        self.crew = CrewMember.objects.create(
            full_name="Pedro Gomez",
            trade=CrewMember.Trade.PLUMBING,
            maintenance_level=2,
            plumbing_area=PlumbingArea.A,
            unit=self.unit,
        )
        self.service_request = ServiceRequest.objects.create(
            request_number="SR-2026-00001",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Leaking sink pipe under second floor restroom.",
            room_number="204",
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Replace corroded P-trap and tighten compression joint.",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("1500.00"),
            planned_start=date(2026, 12, 1),
            planned_end=date(2026, 12, 2),
            request=self.service_request,
        )

    def test_name_validator_rejects_digits(self) -> None:
        user = UserAccount(
            login_id="bad001",
            full_name="Juan 123",
            passcode_hash="hash",
            role=UserAccount.Role.REQUESTER,
        )
        with self.assertRaises(ValidationError):
            user.full_clean()

    def test_foreign_keys_enforce_protect_on_delete(self) -> None:
        with self.assertRaises(ProtectedError):
            self.office.delete()
        with self.assertRaises(ProtectedError):
            self.building.delete()
        with self.assertRaises(ProtectedError):
            self.unit.delete()
        with self.assertRaises(ProtectedError):
            self.service_request.delete()

    def test_task_planned_end_before_start_violates_check_constraint(self) -> None:
        sr2 = ServiceRequest.objects.create(
            request_number="SR-2026-00002",
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Broken wooden door hinge in faculty room.",
            room_number="101",
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                Task.objects.create(
                    description="Invalid date window",
                    urgency=Task.Urgency.NOT_URGENT,
                    cost_class=Task.CostClass.AFFORDABLE,
                    priority_level=1,
                    estimated_total_cost=Decimal("500.00"),
                    planned_start=date(2026, 12, 5),
                    planned_end=date(2026, 12, 4),
                    request=sr2,
                )

    def test_crew_level_and_photo_size_check_constraints(self) -> None:
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                CrewMember.objects.create(
                    full_name="Invalid Level Crew",
                    trade=CrewMember.Trade.GENERAL,
                    maintenance_level=5,
                    unit=self.unit,
                )
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                RequestPhoto.objects.create(
                    file_type=RequestPhoto.FileType.JPG,
                    file_size_kb=5121,
                    request=self.service_request,
                )

    def test_assignment_audit_and_notification_creation(self) -> None:
        assignment = TaskAssignment.objects.create(task=self.task, crew=self.crew)
        log = AuditLogEntry.objects.create(
            action=AuditLogEntry.Action.CREW_ASSIGNMENT,
            new_value=f"Assigned {self.crew.full_name}",
            user=self.supervisor,
            request=self.service_request,
        )
        notif = Notification.objects.create(
            message="Crew assigned to SR-2026-00001",
            user=self.requester,
            request=self.service_request,
        )
        self.assertIsNotNone(assignment.pk)
        self.assertIsNotNone(log.pk)
        self.assertIsNotNone(notif.pk)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RoleBasedAccessControlTC001Tests(TestCase):
    """TC-001: Role-isolated screens and cross-role Access denied enforcement over HTTPS."""

    def setUp(self) -> None:
        self.passcode = "SecurePass#2026"
        passcode_hash = hash_passcode(self.passcode)

        self.office = Office.objects.create(name="Office of the Registrar")
        self.requester = UserAccount.objects.create(
            login_id="req_tc001",
            full_name="Ana Cruz",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.unit_staff = UserAccount.objects.create(
            login_id="unit_tc001",
            full_name="Benito Ramos",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.vpa = UserAccount.objects.create(
            login_id="vpa_tc001",
            full_name="Clara Villanueva",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.login_url = reverse("core:login")
        self.logout_url = reverse("core:logout")
        self.home_url = reverse("core:home")
        self.requester_url = reverse("core:requester_dashboard")
        self.unit_url = reverse("core:unit_dashboard")
        self.vpa_url = reverse("core:vpa_dashboard")

    def _https_login(self, login_id: str, passcode: str | None = None) -> HttpResponse:
        return self.client.post(
            self.login_url,
            data={"login_id": login_id, "passcode": passcode if passcode is not None else self.passcode},
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )

    def test_tc001_login_renders_only_role_designated_screen_over_https(self) -> None:
        cases = [
            (self.requester.login_id, self.requester_url, "IF-001", ("IF-002", "IF-003")),
            (self.unit_staff.login_id, self.unit_url, "IF-002", ("IF-001", "IF-003")),
            (self.vpa.login_id, self.vpa_url, "IF-003", ("IF-001", "IF-002")),
        ]
        for login_id, expected_url, expected_if, forbidden_ifs in cases:
            with self.subTest(login_id=login_id, expected_if=expected_if):
                self.client.logout()
                login_response = self._https_login(login_id)
                self.assertEqual(login_response.status_code, 302)
                self.assertEqual(login_response["Location"], expected_url)

                screen_response = self.client.get(
                    expected_url,
                    secure=True,
                    headers={"X-Forwarded-Proto": "https"},
                )
                self.assertEqual(screen_response.status_code, 200)
                self.assertIn("no-store", screen_response.headers.get("Cache-Control", ""))
                body = screen_response.content.decode("utf-8")
                self.assertIn(expected_if, body)
                for forbidden_if in forbidden_ifs:
                    self.assertNotIn(forbidden_if, body)

    def test_tc001_cross_role_direct_url_returns_access_denied_and_audits(self) -> None:
        matrix = [
            (self.requester, (self.unit_url, self.vpa_url)),
            (self.unit_staff, (self.requester_url, self.vpa_url)),
            (self.vpa, (self.requester_url, self.unit_url)),
        ]
        for account, forbidden_urls in matrix:
            self.client.post(self.logout_url, secure=True)
            login_response = self._https_login(account.login_id)
            self.assertEqual(login_response.status_code, 302)

            for target_url in forbidden_urls:
                with self.subTest(role=account.role, target_url=target_url):
                    before_count = AuditLogEntry.objects.filter(
                        action=AuditLogEntry.Action.DENIED_ACCESS,
                        user=account,
                    ).count()

                    response = self.client.get(
                        target_url,
                        secure=True,
                        headers={"X-Forwarded-Proto": "https"},
                    )
                    self.assertEqual(response.status_code, 403)
                    self.assertEqual(response.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)

                    after_logs = AuditLogEntry.objects.filter(
                        action=AuditLogEntry.Action.DENIED_ACCESS,
                        user=account,
                    ).order_by("-log_id")
                    self.assertEqual(after_logs.count(), before_count + 1)
                    latest = after_logs.first()
                    self.assertIsNotNone(latest)
                    assert latest is not None
                    self.assertEqual(latest.old_value, account.role)
                    self.assertEqual(latest.new_value, target_url)

    def test_unauthenticated_requests_redirect_to_login_over_https(self) -> None:
        for url in (self.home_url, self.requester_url, self.unit_url, self.vpa_url):
            with self.subTest(url=url):
                response = self.client.get(url, secure=True)
                self.assertEqual(response.status_code, 302)
                self.assertEqual(response["Location"], self.login_url)

    def test_authentication_rejects_invalid_pending_rejected_and_inactive_accounts(self) -> None:
        pending_user = UserAccount.objects.create(
            login_id="pend001",
            full_name="Pending User",
            passcode_hash=hash_passcode(self.passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.PENDING,
        )
        rejected_user = UserAccount.objects.create(
            login_id="rej001",
            full_name="Rejected User",
            passcode_hash=hash_passcode(self.passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.REJECTED,
        )
        inactive_user = UserAccount.objects.create(
            login_id="inact001",
            full_name="Inactive User",
            passcode_hash=hash_passcode(self.passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=False,
        )

        # Wrong passcode and unknown login_id
        self.assertEqual(self._https_login(self.requester.login_id, "WrongPass!").status_code, 401)
        self.assertEqual(self._https_login("unknown_user", self.passcode).status_code, 401)

        # Pending, Rejected, Inactive accounts
        for blocked in (pending_user, rejected_user, inactive_user):
            with self.subTest(login_id=blocked.login_id):
                self.assertEqual(self._https_login(blocked.login_id).status_code, 401)

        # Missing required fields
        bad_req = self.client.post(self.login_url, data={"login_id": ""}, secure=True)
        self.assertEqual(bad_req.status_code, 400)

    def test_session_rotation_logout_and_mid_session_deactivation(self) -> None:
        # Establish an anonymous session first
        self.client.get(self.login_url, secure=True)
        session = self.client.session
        session["pre_login_marker"] = "1"
        session.save()
        old_session_key = session.session_key

        login_resp = self._https_login(self.requester.login_id)
        self.assertEqual(login_resp.status_code, 302)
        self.assertNotEqual(self.client.session.session_key, old_session_key)

        # Authenticated user visiting / or /login/ redirects to role home
        self.assertEqual(self.client.get(self.home_url, secure=True)["Location"], self.requester_url)
        self.assertEqual(self.client.get(self.login_url, secure=True)["Location"], self.requester_url)

        # Mid-session soft deactivation revokes access immediately
        self.requester.is_active = False
        self.requester.save(update_fields=["is_active"])
        revoked_resp = self.client.get(self.requester_url, secure=True)
        self.assertEqual(revoked_resp.status_code, 302)
        self.assertEqual(revoked_resp["Location"], self.login_url)

        # Logout clears session for active user
        self._https_login(self.vpa.login_id)
        logout_resp = self.client.post(self.logout_url, secure=True)
        self.assertEqual(logout_resp.status_code, 302)
        self.assertEqual(logout_resp["Location"], self.login_url)
        after_logout = self.client.get(self.vpa_url, secure=True)
        self.assertEqual(after_logout.status_code, 302)
        self.assertEqual(after_logout["Location"], self.login_url)

    def test_role_required_validates_configuration(self) -> None:
        def dummy_view(request: HttpRequest) -> HttpResponse:
            return HttpResponse("ok")

        with self.assertRaises(ValueError):
            role_required()(dummy_view)

        with self.assertRaises(ValueError):
            role_required("Student")(dummy_view)  # type: ignore[arg-type]
