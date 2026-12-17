"""Unit tests for the core 11-entity SRS schema, shared RBAC (TC-001), and app boundaries."""

import ast
from datetime import date
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import DatabaseError, IntegrityError, models, transaction
from django.db.models import ProtectedError
from django.http import HttpRequest, HttpResponse
from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import reverse

from core.approvals import (
    escalate_overtime,
    forward_over_budget_task_to_vpa,
    is_weekend_date,
    list_over_budget_requests_for_vpa,
    list_overtime_tasks_for_vpa,
)

from core.auth import (
    ACCESS_DENIED_MESSAGE,
    hash_passcode,
    role_required,
)
from core.models import (
    AuditLogEntry,
    Building,
    CrewMember,
    Notification,
    Office,
    PlumbingArea,
    RequestPhoto,
    ServiceRequest,
    ServiceRequestDeletionError,
    Task,
    TaskAssignment,
    Unit,
    UserAccount,
)

USER_CLASS_APPS = frozenset({"vpa", "unit", "requester", "crew"})


def _extract_top_level_imports(file_path: Path) -> set[str]:
    """Return top-level module names imported by a Python source file."""
    tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            imported.add(node.module.split(".", 1)[0])
    return imported


class ApplicationIsolationBoundaryTests(SimpleTestCase):
    """Verify vpa/, unit/, requester/, and crew/ communicate only via core/ and config/."""

    def test_user_class_apps_do_not_import_each_other(self) -> None:
        base_dir = Path(settings.BASE_DIR)
        for app_name in sorted(USER_CLASS_APPS):
            forbidden = USER_CLASS_APPS - {app_name}
            app_dir = base_dir / app_name
            self.assertTrue(
                app_dir.is_dir(), f"Missing user-class app directory: {app_name}"
            )

            for py_file in sorted(app_dir.rglob("*.py")):
                with self.subTest(
                    app=app_name, file=str(py_file.relative_to(base_dir))
                ):
                    imports = _extract_top_level_imports(py_file)
                    violations = imports & forbidden
                    self.assertEqual(
                        violations,
                        set(),
                        f"{py_file.relative_to(base_dir)} directly imports sibling app(s): {sorted(violations)}",
                    )

    def test_core_does_not_directly_import_user_class_apps(self) -> None:
        base_dir = Path(settings.BASE_DIR)
        core_dir = base_dir / "core"
        for py_file in sorted(core_dir.rglob("*.py")):
            if py_file.name == "tests.py" or py_file.name.startswith("test_"):
                continue
            with self.subTest(file=str(py_file.relative_to(base_dir))):
                imports = _extract_top_level_imports(py_file)
                violations = imports & USER_CLASS_APPS
                self.assertEqual(
                    violations,
                    set(),
                    f"{py_file.relative_to(base_dir)} directly imports user-class app(s): {sorted(violations)}",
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
            self.requester.delete()
        with self.assertRaises(ServiceRequestDeletionError):
            self.service_request.delete()
        self.assertIs(
            Task._meta.get_field("request").remote_field.on_delete,
            models.PROTECT,
        )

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
        self.requester_passcode = "SecurePass#2026"
        self.passcode = self.requester_passcode
        self.unit_passcode = "UnitPass#202601"
        self.vpa_passcode = "Vpa#2026!SecurePassX"

        self.office = Office.objects.create(name="Office of the Registrar")
        self.requester = UserAccount.objects.create(
            login_id="req_tc001",
            full_name="Ana Cruz",
            passcode_hash=hash_passcode(self.requester_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.unit_staff = UserAccount.objects.create(
            login_id="unit_tc001",
            full_name="Benito Ramos",
            passcode_hash=hash_passcode(self.unit_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="TC-001 Maintenance Unit",
            request_form_details="Facilities service requests.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])
        self.vpa = UserAccount.objects.create(
            login_id="vpa_tc001",
            full_name="Clara Villanueva",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.login_url = reverse("core:login")
        self.logout_url = reverse("core:logout")
        self.home_url = reverse("core:home")
        self.requester_url = reverse("requester:dashboard")
        self.unit_url = reverse("unit:dashboard")
        self.vpa_url = reverse("vpa:dashboard")

    def _https_login(self, login_id: str, passcode: str | None = None) -> HttpResponse:
        if passcode is None:
            passcode = {
                self.requester.login_id: self.requester_passcode,
                self.unit_staff.login_id: self.unit_passcode,
                self.vpa.login_id: self.vpa_passcode,
            }.get(login_id, self.requester_passcode)
        return self.client.post(
            self.login_url,
            data={
                "login_id": login_id,
                "passcode": passcode,
            },
            secure=True,
            headers={"X-Forwarded-Proto": "https"},
        )

    def test_tc001_login_renders_only_role_designated_screen_over_https(self) -> None:
        cases = [
            (self.vpa.login_id, self.vpa_url, "/vpa/", "IF-001", ("IF-002", "IF-003")),
            (
                self.unit_staff.login_id,
                self.unit_url,
                "/unit/",
                "IF-002",
                ("IF-001", "IF-003"),
            ),
            (
                self.requester.login_id,
                self.requester_url,
                "/requester/",
                "IF-003",
                ("IF-001", "IF-002"),
            ),
        ]
        for login_id, expected_url, expected_path, expected_if, forbidden_ifs in cases:
            with self.subTest(login_id=login_id, expected_if=expected_if):
                self.assertEqual(expected_url, expected_path)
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
                self.assertIn(
                    "no-store", screen_response.headers.get("Cache-Control", "")
                )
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
                    self.assertEqual(
                        response.content.decode("utf-8"), ACCESS_DENIED_MESSAGE
                    )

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

    def test_authentication_rejects_invalid_pending_rejected_and_inactive_accounts(
        self,
    ) -> None:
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

        self.assertEqual(
            self._https_login(self.requester.login_id, "WrongPass!").status_code, 401
        )
        self.assertEqual(
            self._https_login("unknown_user", self.passcode).status_code, 401
        )

        for blocked in (pending_user, rejected_user, inactive_user):
            with self.subTest(login_id=blocked.login_id):
                self.assertEqual(self._https_login(blocked.login_id).status_code, 401)

        bad_req = self.client.post(self.login_url, data={"login_id": ""}, secure=True)
        self.assertEqual(bad_req.status_code, 400)

    def test_session_rotation_logout_and_mid_session_deactivation(self) -> None:
        self.client.get(self.login_url, secure=True)
        session = self.client.session
        session["pre_login_marker"] = "1"
        session.save()
        old_session_key = session.session_key

        login_resp = self._https_login(self.requester.login_id)
        self.assertEqual(login_resp.status_code, 302)
        self.assertNotEqual(self.client.session.session_key, old_session_key)

        self.assertEqual(
            self.client.get(self.home_url, secure=True)["Location"], self.requester_url
        )
        self.assertEqual(
            self.client.get(self.login_url, secure=True)["Location"], self.requester_url
        )

        self.requester.is_active = False
        self.requester.save(update_fields=["is_active"])
        revoked_resp = self.client.get(self.requester_url, secure=True)
        self.assertEqual(revoked_resp.status_code, 302)
        self.assertEqual(revoked_resp["Location"], self.login_url)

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
            role_required("Student")(dummy_view)


class OverBudgetApprovalQueueTests(TestCase):
    """Unit tests for core.approvals over-budget queue listing and VPA forwarding (FR-026)."""

    def setUp(self) -> None:
        passcode_hash = hash_passcode("CoreTestPass#26")
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Uy Building")
        self.supervisor = UserAccount.objects.create(
            login_id="sup_core_26",
            full_name="Roberto Lim",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS intake form.",
            supervisor=self.supervisor,
        )
        self.requester = UserAccount.objects.create(
            login_id="req_core_26",
            full_name="Liza Tan",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.active_vpa = UserAccount.objects.create(
            login_id="vpa_core_active",
            full_name="Dr. Elena Cruz",
            passcode_hash=hash_passcode("VpaPasscode#20261234"),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.inactive_vpa = UserAccount.objects.create(
            login_id="vpa_core_inactive",
            full_name="Retired VPA",
            passcode_hash=hash_passcode("VpaPasscode#20265678"),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=False,
        )

    def _create_pair(
        self,
        *,
        request_number: str,
        request_status: str,
        task_status: str,
        cost: Decimal = Decimal("150000.00"),
    ) -> tuple[ServiceRequest, Task]:
        req = ServiceRequest.objects.create(
            request_number=request_number,
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Over-budget roof repair details.",
            room_number="301",
            status=request_status,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        task = Task.objects.create(
            description="Roof repair task",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.SIGNIFICANT,
            priority_level=4,
            estimated_total_cost=cost,
            planned_start=date(2026, 12, 7),
            planned_end=date(2026, 12, 10),
            status=task_status,
            request=req,
        )
        return req, task

    def test_list_over_budget_requests_for_vpa_filters_exact_pair(self) -> None:
        matching_req, _ = self._create_pair(
            request_number="SR-2026-80001",
            request_status=ServiceRequest.Status.FOR_VPA_APPROVAL,
            task_status=Task.Status.AWAITING_APPROVAL,
        )
        self._create_pair(
            request_number="SR-2026-80002",
            request_status=ServiceRequest.Status.SUBMITTED,
            task_status=Task.Status.PENDING,
        )
        self._create_pair(
            request_number="SR-2026-80003",
            request_status=ServiceRequest.Status.FOR_VPA_APPROVAL,
            task_status=Task.Status.PENDING,
        )

        queued = list(list_over_budget_requests_for_vpa())
        self.assertEqual(queued, [matching_req])

    def test_forward_over_budget_task_to_vpa_notifies_active_vpas_only(self) -> None:
        req, task = self._create_pair(
            request_number="SR-2026-80004",
            request_status=ServiceRequest.Status.FOR_VPA_APPROVAL,
            task_status=Task.Status.AWAITING_APPROVAL,
            cost=Decimal("125500.50"),
        )

        notifications = forward_over_budget_task_to_vpa(service_request=req, task=task)

        self.assertEqual(len(notifications), 1)
        self.assertEqual(notifications[0].user, self.active_vpa)
        self.assertEqual(notifications[0].request, req)
        self.assertIn("SR-2026-80004", notifications[0].message)
        self.assertIn(f"Task #{task.task_id}", notifications[0].message)
        self.assertIn("125500.50", notifications[0].message)
        self.assertLessEqual(len(notifications[0].message), 200)
        self.assertFalse(
            Notification.objects.filter(user=self.inactive_vpa, request=req).exists()
        )

    def test_forward_over_budget_task_to_vpa_rejects_invalid_state_or_mismatch(
        self,
    ) -> None:
        req_ok, task_ok = self._create_pair(
            request_number="SR-2026-80005",
            request_status=ServiceRequest.Status.FOR_VPA_APPROVAL,
            task_status=Task.Status.AWAITING_APPROVAL,
        )
        req_pending, task_pending = self._create_pair(
            request_number="SR-2026-80006",
            request_status=ServiceRequest.Status.SUBMITTED,
            task_status=Task.Status.PENDING,
        )

        with self.assertRaises(ValueError):
            forward_over_budget_task_to_vpa(
                service_request=req_pending, task=task_pending
            )

        with self.assertRaises(ValueError):
            forward_over_budget_task_to_vpa(service_request=req_ok, task=task_pending)

        unsaved_req = ServiceRequest(
            request_number="SR-2026-80099",
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Unsaved service request.",
            room_number="101",
            status=ServiceRequest.Status.FOR_VPA_APPROVAL,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        with self.assertRaises(ValueError):
            forward_over_budget_task_to_vpa(service_request=unsaved_req, task=task_ok)

    def test_forward_over_budget_task_to_vpa_rolls_back_on_notification_db_error(
        self,
    ) -> None:
        req, task = self._create_pair(
            request_number="SR-2026-80007",
            request_status=ServiceRequest.Status.FOR_VPA_APPROVAL,
            task_status=Task.Status.AWAITING_APPROVAL,
        )

        with patch(
            "core.approvals.Notification.objects.create",
            side_effect=DatabaseError("simulated DB failure"),
        ):
            with self.assertRaises(DatabaseError):
                forward_over_budget_task_to_vpa(service_request=req, task=task)

        self.assertFalse(Notification.objects.filter(request=req).exists())  # type: ignore[arg-type]


class WeekendOvertimeApprovalQueueTests(TestCase):
    """Unit tests for core.approvals weekend detection, overtime queue, and escalate_overtime (FR-006, FR-008)."""

    def setUp(self) -> None:
        passcode_hash = hash_passcode("CoreTestPass#06")
        self.office = Office.objects.create(name="College of Science")
        self.building = Building.objects.create(name="Rizal Hall")
        self.supervisor = UserAccount.objects.create(
            login_id="sup_core_06",
            full_name="Roberto Lim",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS intake form.",
            supervisor=self.supervisor,
        )
        self.requester = UserAccount.objects.create(
            login_id="req_core_06",
            full_name="Liza Tan",
            passcode_hash=passcode_hash,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.active_vpa = UserAccount.objects.create(
            login_id="vpa_ot_active",
            full_name="Dr. Elena Cruz",
            passcode_hash=hash_passcode("VpaPasscode#20261234"),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.inactive_vpa = UserAccount.objects.create(
            login_id="vpa_ot_inactive",
            full_name="Retired VPA",
            passcode_hash=hash_passcode("VpaPasscode#20265678"),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=False,
        )

    def _create_task(
        self,
        *,
        request_number: str,
        planned_start: date,
        overtime_status: str,
    ) -> tuple[ServiceRequest, Task]:
        req = ServiceRequest.objects.create(
            request_number=request_number,
            job_type=ServiceRequest.JobType.CARPENTRY,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Weekend maintenance repair details.",
            room_number="204",
            status=ServiceRequest.Status.SUBMITTED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        task = Task.objects.create(
            description="Weekend maintenance task",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("1500.00"),
            planned_start=planned_start,
            planned_end=planned_start,
            status=Task.Status.PENDING,
            overtime_status=overtime_status,
            request=req,
        )
        return req, task

    def test_is_weekend_date_across_full_week(self) -> None:
        # 2026-11-30 (Mon) through 2026-12-06 (Sun)
        expected = [
            (date(2026, 11, 30), False),  # Monday
            (date(2026, 12, 1), False),   # Tuesday
            (date(2026, 12, 2), False),   # Wednesday
            (date(2026, 12, 3), False),   # Thursday
            (date(2026, 12, 4), False),   # Friday
            (date(2026, 12, 5), True),    # Saturday
            (date(2026, 12, 6), True),    # Sunday
        ]
        for day, expected_weekend in expected:
            with self.subTest(day=day.isoformat()):
                self.assertEqual(is_weekend_date(day), expected_weekend)

    def test_list_overtime_tasks_for_vpa_returns_only_awaiting_vpa(self) -> None:
        _, awaiting_task = self._create_task(
            request_number="SR-2026-90001",
            planned_start=date(2026, 12, 5),
            overtime_status=Task.OvertimeStatus.AWAITING_VPA,
        )
        self._create_task(
            request_number="SR-2026-90002",
            planned_start=date(2026, 12, 7),
            overtime_status=Task.OvertimeStatus.NOT_NEEDED,
        )
        self._create_task(
            request_number="SR-2026-90003",
            planned_start=date(2026, 12, 5),
            overtime_status=Task.OvertimeStatus.APPROVED,
        )
        self._create_task(
            request_number="SR-2026-90004",
            planned_start=date(2026, 12, 6),
            overtime_status=Task.OvertimeStatus.DECLINED,
        )

        self.assertEqual(list(list_overtime_tasks_for_vpa()), [awaiting_task])

    def test_escalate_overtime_notifies_active_vpa_only(self) -> None:
        req, task = self._create_task(
            request_number="SR-2026-90005",
            planned_start=date(2026, 12, 5),
            overtime_status=Task.OvertimeStatus.AWAITING_VPA,
        )
        notifications = escalate_overtime(task=task)
        self.assertEqual(len(notifications), 1)
        self.assertEqual(notifications[0].user, self.active_vpa)
        self.assertEqual(notifications[0].request, req)
        self.assertIn("SR-2026-90005", notifications[0].message)
        self.assertIn(f"Task #{task.task_id}", notifications[0].message)
        self.assertIn("2026-12-05", notifications[0].message)
        self.assertLessEqual(len(notifications[0].message), 200)
        self.assertFalse(
            Notification.objects.filter(user=self.inactive_vpa, request=req).exists()
        )

    def test_escalate_overtime_rejects_non_awaiting_and_unsaved_tasks(self) -> None:
        _, not_needed_task = self._create_task(
            request_number="SR-2026-90006",
            planned_start=date(2026, 12, 7),
            overtime_status=Task.OvertimeStatus.NOT_NEEDED,
        )
        with self.assertRaises(ValueError):
            escalate_overtime(task=not_needed_task)

        unsaved_task = Task(
            description="Unsaved",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("100.00"),
            planned_start=date(2026, 12, 5),
            planned_end=date(2026, 12, 5),
            overtime_status=Task.OvertimeStatus.AWAITING_VPA,
            request=not_needed_task.request,
        )
        with self.assertRaises(ValueError):
            escalate_overtime(task=unsaved_task)

    def test_escalate_overtime_rolls_back_on_notification_db_error(self) -> None:
        req, task = self._create_task(
            request_number="SR-2026-90007",
            planned_start=date(2026, 12, 6),
            overtime_status=Task.OvertimeStatus.AWAITING_VPA,
        )
        with patch(
            "core.approvals.Notification.objects.create",
            side_effect=DatabaseError("simulated DB failure"),
        ):
            with self.assertRaises(DatabaseError):
                escalate_overtime(task=task)

        self.assertFalse(Notification.objects.filter(request=req).exists())  # type: ignore[arg-type]


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class ServiceRequestDeletionBlockTC041Tests(TestCase):
    """TC-041: Block ServiceRequest deletion across HTTP/API, ORM, Admin, and DB layers and log Denied deletion (FR-041, BR-017, DR-051, IF-007, NFR-008)."""

    def setUp(self) -> None:
        from django.core.cache import cache

        cache.clear()
        self.vpa_passcode = "Vpa#2026!NoDelete20!"
        self.staff_passcode = "UnitStaff#2026!"
        self.req_passcode = "Requester#2026!"

        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")

        self.vpa = UserAccount.objects.create(
            login_id="vpa_tc041",
            full_name="Dr. Elena Mendoza",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_staff = UserAccount.objects.create(
            login_id="sup_tc041",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS standard form.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="req_tc041",
            full_name="Prof. Mario Santos",
            passcode_hash=hash_passcode(self.req_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )

        self.service_request = ServiceRequest.objects.create(
            request_number="SR-2026-04101",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Repair main drainage pipe in laboratory.",
            room_number="EB109",
            status=ServiceRequest.Status.SUBMITTED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )

        self.login_url = reverse("core:login")
        self.core_delete_url = reverse(
            "core:service_request_delete",
            kwargs={"request_id": self.service_request.request_id},
        )
        self.requester_delete_url = reverse(
            "requester:request_delete",
            kwargs={"request_id": self.service_request.request_id},
        )
        self.requester_detail_url = reverse(
            "requester:request_detail",
            kwargs={"request_id": self.service_request.request_id},
        )

    def tearDown(self) -> None:
        from django.core.cache import cache

        cache.clear()

    def _login(self, user: UserAccount, passcode: str) -> None:
        self.client.logout()
        resp = self.client.post(
            self.login_url,
            data={"login_id": user.login_id, "passcode": passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def test_tc041_http_deletion_blocked_for_all_roles_and_logged(self) -> None:
        from core.models import SERVICE_REQUEST_DELETION_FORBIDDEN_MESSAGE

        role_cases = (
            (self.vpa, self.vpa_passcode),
            (self.unit_staff, self.staff_passcode),
            (self.requester, self.req_passcode),
        )
        for actor, passcode in role_cases:
            with self.subTest(role=actor.role):
                self._login(actor, passcode)

                for url in (self.core_delete_url, self.requester_delete_url):
                    resp_post = self.client.post(url, secure=True)
                    self.assertEqual(resp_post.status_code, 403)
                    self.assertEqual(
                        resp_post.content.decode("utf-8"),
                        SERVICE_REQUEST_DELETION_FORBIDDEN_MESSAGE,
                    )

                    resp_delete = self.client.delete(url, secure=True)
                    self.assertEqual(resp_delete.status_code, 403)
                    self.assertEqual(
                        resp_delete.content.decode("utf-8"),
                        SERVICE_REQUEST_DELETION_FORBIDDEN_MESSAGE,
                    )

                self.assertEqual(
                    AuditLogEntry.objects.filter(
                        action=AuditLogEntry.Action.DENIED_DELETION,
                        user=actor,
                        request=self.service_request,
                    ).count(),
                    4,
                )

        # Requester sending HTTP DELETE directly to request detail is also blocked and audited
        self._login(self.requester, self.req_passcode)
        detail_delete = self.client.delete(self.requester_detail_url, secure=True)
        self.assertEqual(detail_delete.status_code, 403)
        self.assertEqual(
            detail_delete.content.decode("utf-8"),
            SERVICE_REQUEST_DELETION_FORBIDDEN_MESSAGE,
        )
        self.assertEqual(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.DENIED_DELETION,
                user=self.requester,
                request=self.service_request,
            ).count(),
            5,
        )
        self.assertTrue(
            ServiceRequest.objects.filter(
                request_id=self.service_request.request_id
            ).exists()
        )

    def test_tc041_orm_model_queryset_and_admin_delete_blocked(self) -> None:
        from django.contrib import admin
        from django.test import RequestFactory

        from core.models import ServiceRequestDeletionError

        with self.assertRaises(ServiceRequestDeletionError):
            self.service_request.delete()

        with self.assertRaises(ServiceRequestDeletionError):
            ServiceRequest.objects.filter(
                request_id=self.service_request.request_id
            ).delete()

        model_admin = admin.site._registry[ServiceRequest]
        fake_req = RequestFactory().get("/admin/core/servicerequest/")
        self.assertFalse(model_admin.has_delete_permission(fake_req, self.service_request))
        self.assertTrue(
            ServiceRequest.objects.filter(
                request_id=self.service_request.request_id
            ).exists()
        )

    def test_tc041_database_trigger_blocks_raw_sql_delete(self) -> None:
        from django.db import connection

        with self.assertRaises((DatabaseError, IntegrityError)):
            with transaction.atomic():
                with connection.cursor() as cursor:
                    cursor.execute(
                        "DELETE FROM service_request WHERE request_id = %s",
                        [self.service_request.request_id],
                    )

        self.assertTrue(
            ServiceRequest.objects.filter(
                request_id=self.service_request.request_id
            ).exists()
        )


class TransactionalAuditLogTC042Tests(TestCase):
    """TC-042: Atomic AuditLogEntry creation across all 5 operational actions and rollback on DB write failure (FR-042, BR-017, DR-051..DR-055, DR-073, DR-074, Figure 8.2)."""

    def setUp(self) -> None:
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")
        self.vpa = UserAccount.objects.create(
            login_id="vpa_tc042",
            full_name="Dr. Elena Mendoza",
            passcode_hash=hash_passcode("Vpa#2026!AuditTest20"),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_staff = UserAccount.objects.create(
            login_id="sup_tc042",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode("UnitStaff#2026!"),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS standard form.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="req_tc042",
            full_name="Prof. Mario Santos",
            passcode_hash=hash_passcode("Requester#2026!"),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.crew = CrewMember.objects.create(
            full_name="Lito Navarro",
            trade=CrewMember.Trade.PLUMBING,
            maintenance_level=3,
            status=CrewMember.Status.AVAILABLE,
            unit=self.unit,
        )
        self._req_counter = 1

    def _create_request_and_task(
        self,
        *,
        req_status: str = ServiceRequest.Status.PROCESSED,
        task_status: str = Task.Status.PENDING,
        priority_level: int = 2,
    ) -> tuple[ServiceRequest, Task]:
        req = ServiceRequest.objects.create(
            request_number=f"SR-2026-042{self._req_counter:02d}",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Repair laboratory main pipe connection.",
            room_number="EB110",
            status=req_status,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self._req_counter += 1
        task = Task.objects.create(
            description="Repair laboratory main pipe",
            urgency=Task.Urgency.NOT_URGENT,
            cost_class=Task.CostClass.SIGNIFICANT,
            priority_level=priority_level,
            estimated_total_cost=Decimal("5000.00"),
            planned_start=date(2026, 12, 14),
            planned_end=date(2026, 12, 15),
            status=task_status,
            request=req,
        )
        return req, task

    def _assert_audit_fields(
        self,
        entry: AuditLogEntry,
        *,
        actor: UserAccount,
        action: str,
        service_request: ServiceRequest,
    ) -> None:
        from core.audit import format_audit_timestamp

        self.assertEqual(entry.user_id, actor.user_id)
        self.assertEqual(entry.action, action)
        self.assertEqual(entry.request_id, service_request.request_id)
        self.assertTrue(entry.old_value)
        self.assertTrue(entry.new_value)
        self.assertIsNotNone(entry.logged_at)
        self.assertRegex(
            format_audit_timestamp(entry.logged_at),
            r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$",
        )

    def test_tc042_all_five_audited_actions_record_complete_audit_entries(self) -> None:
        from core.audit import run_audited_transaction
        from unit.services import (
            assign_available_crew_to_task,
            mark_task_started,
            reschedule_task_dates,
        )
        from vpa.services import approve_over_budget_request

        # 1. STATUS_CHANGE
        req_status, task_status = self._create_request_and_task()
        mark_task_started(actor=self.unit_staff, task=task_status)
        status_entry = AuditLogEntry.objects.get(
            action=AuditLogEntry.Action.STATUS_CHANGE,
            request=req_status,
        )
        self._assert_audit_fields(
            status_entry,
            actor=self.unit_staff,
            action=AuditLogEntry.Action.STATUS_CHANGE,
            service_request=req_status,
        )

        # 2. CREW_ASSIGNMENT
        req_crew, task_crew = self._create_request_and_task()
        assign_available_crew_to_task(
            actor=self.unit_staff,
            task=task_crew,
            crew_id=self.crew.crew_id,
        )
        crew_entry = AuditLogEntry.objects.get(
            action=AuditLogEntry.Action.CREW_ASSIGNMENT,
            request=req_crew,
        )
        self._assert_audit_fields(
            crew_entry,
            actor=self.unit_staff,
            action=AuditLogEntry.Action.CREW_ASSIGNMENT,
            service_request=req_crew,
        )

        # 3. DATE_CHANGE
        req_date, task_date = self._create_request_and_task()
        date_reason = "Parts delivery shifted by one day."
        reschedule_task_dates(
            actor=self.unit_staff,
            task=task_date,
            planned_start=date(2026, 12, 16),
            planned_end=date(2026, 12, 17),
            reason=date_reason,
        )
        date_entry = AuditLogEntry.objects.get(
            action=AuditLogEntry.Action.DATE_CHANGE,
            request=req_date,
        )
        self._assert_audit_fields(
            date_entry,
            actor=self.unit_staff,
            action=AuditLogEntry.Action.DATE_CHANGE,
            service_request=req_date,
        )
        self.assertEqual(date_entry.reason, date_reason)

        # 4. PRIORITY_OVERRIDE
        req_prio, task_prio = self._create_request_and_task(priority_level=2)
        override_reason = "Safety hazard escalated by campus administration."

        def _override() -> tuple[Task, str, str, ServiceRequest]:
            old_val = f"Priority {task_prio.priority_level}"
            task_prio.priority_level = 4
            task_prio.save(update_fields=["priority_level"])
            return task_prio, old_val, "Priority 4", req_prio

        _, prio_entry = run_audited_transaction(
            actor=self.unit_staff,
            action=AuditLogEntry.Action.PRIORITY_OVERRIDE,
            operation=_override,
            reason=override_reason,
        )
        self._assert_audit_fields(
            prio_entry,
            actor=self.unit_staff,
            action=AuditLogEntry.Action.PRIORITY_OVERRIDE,
            service_request=req_prio,
        )
        self.assertEqual(prio_entry.reason, override_reason)

        # 5. VPA_DECISION
        req_vpa, task_vpa = self._create_request_and_task(
            req_status=ServiceRequest.Status.FOR_VPA_APPROVAL,
            task_status=Task.Status.AWAITING_APPROVAL,
        )
        approve_over_budget_request(
            vpa_user=self.vpa,
            request_id=req_vpa.request_id,
        )
        vpa_entry = AuditLogEntry.objects.get(
            action=AuditLogEntry.Action.VPA_DECISION,
            request=req_vpa,
        )
        self._assert_audit_fields(
            vpa_entry,
            actor=self.vpa,
            action=AuditLogEntry.Action.VPA_DECISION,
            service_request=req_vpa,
        )

    def test_tc042_audit_db_write_failure_rolls_back_underlying_change_and_logs_error(self) -> None:
        from core.audit import AuditWriteError, run_audited_transaction
        from unit.services import (
            CrewAssignmentError,
            TaskRescheduleError,
            TaskStartError,
            assign_available_crew_to_task,
            mark_task_started,
            reschedule_task_dates,
        )
        from vpa.services import (
            OverBudgetApprovalError,
            approve_over_budget_request,
        )

        # 1. run_audited_transaction (PRIORITY_OVERRIDE) rolls back and logs error
        req_p, task_p = self._create_request_and_task(priority_level=2)

        def _override_fail() -> tuple[Task, str, str, ServiceRequest]:
            task_p.priority_level = 4
            task_p.save(update_fields=["priority_level"])
            return task_p, "Priority 2", "Priority 4", req_p

        with self.assertLogs("core.audit", level="ERROR"):
            with patch(
                "core.audit.AuditLogEntry.objects.create",
                side_effect=DatabaseError("simulated audit write failure"),
            ):
                with self.assertRaises(AuditWriteError):
                    run_audited_transaction(
                        actor=self.unit_staff,
                        action=AuditLogEntry.Action.PRIORITY_OVERRIDE,
                        operation=_override_fail,
                        reason="Emergency safety escalation",
                    )
        task_p.refresh_from_db()
        self.assertEqual(task_p.priority_level, 2)
        self.assertFalse(AuditLogEntry.objects.filter(request=req_p).exists())

        # 2. STATUS_CHANGE rollback
        req_s, task_s = self._create_request_and_task()
        with patch(
            "unit.services.AuditLogEntry.objects.create",
            side_effect=DatabaseError("simulated audit failure"),
        ):
            with self.assertRaises(TaskStartError):
                mark_task_started(actor=self.unit_staff, task=task_s)
        task_s.refresh_from_db()
        self.assertEqual(task_s.status, Task.Status.PENDING)
        self.assertIsNone(task_s.actual_start)

        # 3. CREW_ASSIGNMENT rollback
        req_c, task_c = self._create_request_and_task()
        with patch(
            "unit.services.AuditLogEntry.objects.create",
            side_effect=DatabaseError("simulated audit failure"),
        ):
            with self.assertRaises(CrewAssignmentError):
                assign_available_crew_to_task(
                    actor=self.unit_staff,
                    task=task_c,
                    crew_id=self.crew.crew_id,
                )
        self.crew.refresh_from_db()
        self.assertEqual(self.crew.status, CrewMember.Status.AVAILABLE)
        self.assertFalse(TaskAssignment.objects.filter(task=task_c).exists())

        # 4. DATE_CHANGE rollback
        req_d, task_d = self._create_request_and_task()
        orig_start, orig_end = task_d.planned_start, task_d.planned_end
        with patch(
            "unit.services.AuditLogEntry.objects.create",
            side_effect=DatabaseError("simulated audit failure"),
        ):
            with self.assertRaises(TaskRescheduleError):
                reschedule_task_dates(
                    actor=self.unit_staff,
                    task=task_d,
                    planned_start=date(2026, 12, 16),
                    planned_end=date(2026, 12, 17),
                    reason="Material delay",
                )
        task_d.refresh_from_db()
        self.assertEqual(task_d.planned_start, orig_start)
        self.assertEqual(task_d.planned_end, orig_end)

        # 5. VPA_DECISION rollback
        req_v, task_v = self._create_request_and_task(
            req_status=ServiceRequest.Status.FOR_VPA_APPROVAL,
            task_status=Task.Status.AWAITING_APPROVAL,
        )
        with patch(
            "vpa.services.AuditLogEntry.objects.create",
            side_effect=DatabaseError("simulated audit failure"),
        ):
            with self.assertRaises(OverBudgetApprovalError):
                approve_over_budget_request(
                    vpa_user=self.vpa,
                    request_id=req_v.request_id,
                )
        req_v.refresh_from_db()
        task_v.refresh_from_db()
        self.assertEqual(req_v.status, ServiceRequest.Status.FOR_VPA_APPROVAL)
        self.assertEqual(task_v.status, Task.Status.AWAITING_APPROVAL)

    def test_tc042_audit_entry_validation_enforces_required_reason_and_fields(self) -> None:
        from core.audit import record_audit_entry

        req, _ = self._create_request_and_task()

        with self.assertRaises(ValueError):
            record_audit_entry(
                actor=self.unit_staff,
                action=AuditLogEntry.Action.PRIORITY_OVERRIDE,
                old_value="Priority 2",
                new_value="Priority 4",
                reason="   ",
                service_request=req,
            )

        with self.assertRaises(ValueError):
            record_audit_entry(
                actor=self.unit_staff,
                action=AuditLogEntry.Action.DATE_CHANGE,
                old_value="Start: 2026-12-14",
                new_value="Start: 2026-12-16",
                reason="",
                service_request=req,
            )

        with self.assertRaises(ValueError):
            record_audit_entry(
                actor=self.unit_staff,
                action="UnknownAction",
                old_value="A",
                new_value="B",
                service_request=req,
            )

        with self.assertRaises(ValueError):
            record_audit_entry(
                actor=self.unit_staff,
                action=AuditLogEntry.Action.STATUS_CHANGE,
                old_value="Pending",
                new_value="   ",
                service_request=req,
            )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class PerformanceNFR001TC044Tests(TestCase):
    """TC-044 / NFR-001: VPA Unit View (FR-007) and Supervisor Task List (FR-023, FR-037) render p95 <= 3.0s (target 1.5s) across 5,000 records and 50 active users."""

    @classmethod
    def setUpTestData(cls) -> None:
        cls.vpa_passcode = "Vpa#2026!PerfTest20!"
        cls.staff_passcode = "UnitStaff#2026!"

        cls.office = Office.objects.create(name="College of Engineering")
        cls.building = Building.objects.create(name="Engineering Building")

        cls.vpa = UserAccount.objects.create(
            login_id="vpa_tc044",
            full_name="Dr. Elena Mendoza",
            passcode_hash=hash_passcode(cls.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        cls.unit_staff = UserAccount.objects.create(
            login_id="sup_tc044",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(cls.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        cls.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS standard form.",
            supervisor=cls.unit_staff,
        )
        cls.unit_staff.unit = cls.unit
        cls.unit_staff.save(update_fields=["unit"])

        # Populate 50 active users (1 VPA + 1 Unit Staff + 48 Requesters)
        req_hash = hash_passcode("Requester#2026!")
        requesters = UserAccount.objects.bulk_create(
            [
                UserAccount(
                    login_id=f"req_tc044_{idx:02d}",
                    full_name=f"Requester User {idx}",
                    passcode_hash=req_hash,
                    role=UserAccount.Role.REQUESTER,
                    account_status=UserAccount.AccountStatus.ACTIVE,
                    is_active=True,
                    office=cls.office,
                )
                for idx in range(1, 49)
            ]
        )

        # Populate 5,000 request + task records (2,500 ServiceRequests + 2,500 Tasks)
        req_statuses = (
            ServiceRequest.Status.SUBMITTED,
            ServiceRequest.Status.PROCESSED,
            ServiceRequest.Status.FOR_VPA_APPROVAL,
            ServiceRequest.Status.DECLINED,
        )
        task_statuses = (
            Task.Status.PENDING,
            Task.Status.IN_PROGRESS,
            Task.Status.AWAITING_APPROVAL,
            Task.Status.FINISHED,
            Task.Status.CONFIRMED,
        )
        base_start = date(2026, 12, 1)

        service_requests = ServiceRequest.objects.bulk_create(
            [
                ServiceRequest(
                    request_number=f"SR-2026-{44000 + i:05d}",
                    job_type=ServiceRequest.JobType.PLUMBING,
                    work_category=ServiceRequest.WorkCategory.REPAIR,
                    details=f"Maintenance request item #{i} for campus facility triage.",
                    room_number=f"R{(i % 200) + 1}",
                    status=req_statuses[i % len(req_statuses)],
                    requester=requesters[i % len(requesters)],
                    office=cls.office,
                    building=cls.building,
                    unit=cls.unit,
                )
                for i in range(2500)
            ],
            batch_size=500,
        )

        Task.objects.bulk_create(
            [
                Task(
                    description=f"Maintenance task #{i} for campus facility triage",
                    urgency=(
                        Task.Urgency.URGENT if i % 2 == 0 else Task.Urgency.NOT_URGENT
                    ),
                    cost_class=(
                        Task.CostClass.SIGNIFICANT
                        if i % 3 == 0
                        else Task.CostClass.AFFORDABLE
                    ),
                    priority_level=(i % 4) + 1,
                    estimated_total_cost=Decimal("2500.00"),
                    planned_start=base_start,
                    planned_end=base_start,
                    status=task_statuses[i % len(task_statuses)],
                    request=sr,
                )
                for i, sr in enumerate(service_requests)
            ],
            batch_size=500,
        )

    def _login(self, user: UserAccount, passcode: str) -> None:
        self.client.logout()
        resp = self.client.post(
            reverse("core:login"),
            data={"login_id": user.login_id, "passcode": passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    @staticmethod
    def _percentile(samples: list[float], pct: float) -> float:
        ordered = sorted(samples)
        idx = max(0, min(len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1)))))
        return ordered[idx]

    def test_tc044_vpa_unit_view_and_supervisor_task_list_p95_under_3s(self) -> None:
        import time

        self.assertEqual(ServiceRequest.objects.count() + Task.objects.count(), 5000)
        self.assertEqual(UserAccount.objects.filter(is_active=True).count(), 50)

        # 50 timed page loads of VPA Unit View (FR-007)
        from django.db import connection
        from django.test.utils import CaptureQueriesContext

        self._login(self.vpa, self.vpa_passcode)
        vpa_unit_url = reverse("vpa:unit_view", kwargs={"unit_id": self.unit.unit_id})
        vpa_times: list[float] = []
        with CaptureQueriesContext(connection) as vpa_queries:
            warm = self.client.get(vpa_unit_url, secure=True)
        self.assertEqual(warm.status_code, 200)
        self.assertLessEqual(len(vpa_queries), 8)
        self.assertContains(warm, "2500")

        for _ in range(50):
            t0 = time.perf_counter()
            resp = self.client.get(vpa_unit_url, secure=True)
            elapsed = time.perf_counter() - t0
            self.assertEqual(resp.status_code, 200)
            vpa_times.append(elapsed)

        # 50 timed page loads of Supervisor Task List (FR-023, FR-037)
        self._login(self.unit_staff, self.staff_passcode)
        unit_dash_url = reverse("unit:dashboard")
        unit_times: list[float] = []
        with CaptureQueriesContext(connection) as unit_queries:
            warm_unit = self.client.get(unit_dash_url, secure=True)
        self.assertEqual(warm_unit.status_code, 200)
        self.assertLessEqual(len(unit_queries), 6)

        for _ in range(50):
            t0 = time.perf_counter()
            resp = self.client.get(unit_dash_url, secure=True)
            elapsed = time.perf_counter() - t0
            self.assertEqual(resp.status_code, 200)
            unit_times.append(elapsed)

        vpa_p50 = self._percentile(vpa_times, 50)
        vpa_p95 = self._percentile(vpa_times, 95)
        vpa_max = max(vpa_times)

        unit_p50 = self._percentile(unit_times, 50)
        unit_p95 = self._percentile(unit_times, 95)
        unit_max = max(unit_times)

        print(
            f"\n[TC-044 Load Report | 5,000 records | 50 active users | 50 timed loads each]\n"
            f"  VPA Unit View (FR-007):        p50={vpa_p50:.4f}s  p95={vpa_p95:.4f}s  max={vpa_max:.4f}s\n"
            f"  Supervisor Task List (FR-023): p50={unit_p50:.4f}s  p95={unit_p95:.4f}s  max={unit_max:.4f}s"
        )

        self.assertLessEqual(vpa_p95, 3.0)
        self.assertLessEqual(unit_p95, 3.0)
        self.assertLessEqual(vpa_p95, 1.5)
        self.assertLessEqual(unit_p95, 1.5)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UsabilityFormsNFR006TC049Tests(TestCase):
    """TC-049 / NFR-006: Verify IF-003 request submission and IF-002 task conversion forms provide clear labels, inline helper text, mobile input hints, and accessible validation feedback."""

    def setUp(self) -> None:
        from django.core.cache import cache

        cache.clear()
        self.req_passcode = "Requester#2026!"
        self.staff_passcode = "UnitStaff#2026!"
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")

        self.unit_staff = UserAccount.objects.create(
            login_id="sup_tc049",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS standard form.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="req_tc049",
            full_name="Prof. Mario Santos",
            passcode_hash=hash_passcode(self.req_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.service_request = ServiceRequest.objects.create(
            request_number="SR-2026-04901",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Leaking faucet in Room 204 since Monday morning.",
            room_number="204",
            status=ServiceRequest.Status.SUBMITTED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.login_url = reverse("core:login")

    def tearDown(self) -> None:
        from django.core.cache import cache

        cache.clear()

    def _login(self, user: UserAccount, passcode: str) -> None:
        self.client.logout()
        resp = self.client.post(
            self.login_url,
            data={"login_id": user.login_id, "passcode": passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def test_tc049_if003_request_submission_form_usability_and_validation(self) -> None:
        self._login(self.requester, self.req_passcode)
        create_url = reverse("requester:request_create")

        get_resp = self.client.get(create_url, secure=True)
        self.assertEqual(get_resp.status_code, 200)
        body = get_resp.content.decode("utf-8")
        self.assertIn("At least 10 characters.", body)
        self.assertIn('minlength="10"', body)
        self.assertIn('maxlength="1000"', body)
        self.assertIn("e.g., 204 or Lab 3", body)
        self.assertIn("What happens next", body)

        # Short details trigger clear inline alert feedback
        bad_resp = self.client.post(
            create_url,
            data={
                "unit": str(self.unit.unit_id),
                "job_type": ServiceRequest.JobType.PLUMBING,
                "work_category": ServiceRequest.WorkCategory.REPAIR,
                "details": "Leak",
                "room_number": "204",
                "office": str(self.office.office_id),
                "building": str(self.building.building_id),
            },
            secure=True,
        )
        self.assertEqual(bad_resp.status_code, 400)
        self.assertContains(bad_resp, 'data-invalid="true"', status_code=400)
        self.assertContains(bad_resp, 'role="alert"', status_code=400)

    def test_tc049_if002_task_conversion_form_usability_and_validation(self) -> None:
        self._login(self.unit_staff, self.staff_passcode)
        convert_url = reverse(
            "unit:task_convert",
            kwargs={"request_id": self.service_request.request_id},
        )

        get_resp = self.client.get(convert_url, secure=True)
        self.assertEqual(get_resp.status_code, 200)
        body = get_resp.content.decode("utf-8")
        self.assertIn("Work description", body)
        self.assertIn("Estimated total cost (PHP)", body)
        self.assertIn('inputmode="decimal"', body)
        self.assertIn("Weekend start dates automatically request VPA overtime approval.", body)
        self.assertIn("Must be on or after the planned start date.", body)

        # Missing description and reversed dates produce clear field-level alerts
        bad_resp = self.client.post(
            convert_url,
            data={
                "description": "",
                "urgency": Task.Urgency.URGENT,
                "cost_class": Task.CostClass.AFFORDABLE,
                "estimated_total_cost": "1000.00",
                "planned_start": "2026-12-18",
                "planned_end": "2026-12-16",
            },
            secure=True,
        )
        self.assertEqual(bad_resp.status_code, 400)
        self.assertContains(
            bad_resp,
            "Please enter a brief description of the work to perform.",
            status_code=400,
        )
        self.assertContains(
            bad_resp,
            "Planned end cannot be before planned start.",
            status_code=400,
        )


@override_settings(
    FMS_DISPLAY_SIGNING_KEY="tc050-cross-browser-signing-key",
    SESSION_COOKIE_SECURE=True,
    CSRF_COOKIE_SECURE=True,
)
class CrossBrowserResponsiveNFR007TC050Tests(TestCase):
    """TC-050 / NFR-007: Verify responsive CSS rules, viewport meta tags, and clean rendering across all Must-have workflows (1920x1080, 360x800, monitor)."""

    def setUp(self) -> None:
        from django.core import signing
        from django.core.cache import cache

        cache.clear()
        self.vpa_passcode = "Vpa#2026!Compat2026!"
        self.staff_passcode = "UnitStaff#2026!"
        self.req_passcode = "Requester#2026!"

        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")

        self.vpa = UserAccount.objects.create(
            login_id="vpa_tc050",
            full_name="Dr. Elena Mendoza",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_staff = UserAccount.objects.create(
            login_id="sup_tc050",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS standard form.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="req_tc050",
            full_name="Prof. Mario Santos",
            passcode_hash=hash_passcode(self.req_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.service_request = ServiceRequest.objects.create(
            request_number="SR-2026-05001",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Repair classroom sink pipe connection.",
            room_number="EB205",
            status=ServiceRequest.Status.SUBMITTED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Repair classroom sink pipe",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("2000.00"),
            planned_start=date(2026, 12, 14),
            planned_end=date(2026, 12, 15),
            status=Task.Status.PENDING,
            request=self.service_request,
        )
        self.display_token = signing.dumps(
            {"unit_id": self.unit.unit_id},
            key="tc050-cross-browser-signing-key",
            salt="crew.task-display",
            compress=True,
        )
        self.login_url = reverse("core:login")

    def tearDown(self) -> None:
        from django.core.cache import cache

        cache.clear()

    def _login(self, user: UserAccount, passcode: str) -> None:
        self.client.logout()
        resp = self.client.post(
            self.login_url,
            data={"login_id": user.login_id, "passcode": passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def test_tc050_responsive_and_cross_browser_css_rules_present(self) -> None:
        app_css = Path("static/css/app.css").read_text(encoding="utf-8")

        for token in (
            "-webkit-backdrop-filter",
            "-webkit-text-size-adjust",
            "@media",
            "40rem",
            "48rem",
            "64rem",
            "overflow-x:auto",
            "focus-visible",
            "Plus Jakarta Sans",
            "x-cloak",
        ):
            self.assertIn(token, app_css)

        for legacy_path in (
            "static/css/design-system.css",
            "static/css/task-display.css",
            "static/js/app.js",
            "static/js/unit-login.js",
        ):
            self.assertFalse(Path(legacy_path).exists(), f"Legacy asset still exists: {legacy_path}")

        for vendor_path in (
            "static/js/vendor/htmx.min.js",
            "static/js/vendor/alpine.min.js",
            "static/js/vendor/alpine-collapse.min.js",
            "static/js/vendor/alpine-focus.min.js",
        ):
            self.assertTrue(Path(vendor_path).exists(), f"Missing vendored asset: {vendor_path}")

    def test_tc050_must_have_workflows_render_with_viewport_meta_across_roles(self) -> None:
        # Public/shared entry + Crew Task Display (FR-001, FR-039)
        for url in (
            self.login_url,
            reverse("crew:task_display", kwargs={"token": self.display_token}),
        ):
            resp = self.client.get(url, secure=True)
            self.assertEqual(resp.status_code, 200)
            self.assertIn('name="viewport"', resp.content.decode("utf-8"))

        # VPA Must-have screens (IF-001)
        self._login(self.vpa, self.vpa_passcode)
        for url in (
            reverse("vpa:dashboard"),
            reverse("vpa:unit_view", kwargs={"unit_id": self.unit.unit_id}),
            reverse("vpa:approvals"),
        ):
            resp = self.client.get(url, secure=True)
            self.assertEqual(resp.status_code, 200)
            self.assertIn('name="viewport"', resp.content.decode("utf-8"))

        # Unit Secretary/Supervisor Must-have screens (IF-002)
        self._login(self.unit_staff, self.staff_passcode)
        for url in (
            reverse("unit:dashboard"),
            reverse("unit:task_convert", kwargs={"request_id": self.service_request.request_id}),
            reverse("unit:task_assign_crew", kwargs={"task_id": self.task.task_id}),
            reverse("unit:phone_request_encode"),
            reverse("crew:dashboard"),
        ):
            resp = self.client.get(url, secure=True)
            self.assertEqual(resp.status_code, 200)
            self.assertIn('name="viewport"', resp.content.decode("utf-8"))

        # Requester Must-have screens (IF-003)
        self._login(self.requester, self.req_passcode)
        for url in (
            reverse("requester:dashboard"),
            reverse("requester:request_create"),
            reverse("requester:request_detail", kwargs={"request_id": self.service_request.request_id}),
        ):
            resp = self.client.get(url, secure=True)
            self.assertEqual(resp.status_code, 200)
            self.assertIn('name="viewport"', resp.content.decode("utf-8"))


@override_settings(
    SECURE_SSL_REDIRECT=True,
    SESSION_COOKIE_SECURE=True,
    CSRF_COOKIE_SECURE=True,
)
class DataPrivacyRA10173NFR008TC051Tests(TestCase):
    """TC-051 / NFR-008: Verify HTTPS enforcement (IF-009), immutable ServiceRequest (FR-041), atomic audit logging (FR-042), PII-free VPA Unit View (FR-007), registration privacy consent (FR-011), and 1-year read-notification pruning (AS-12)."""

    def setUp(self) -> None:
        from django.core.cache import cache

        cache.clear()
        self.vpa_passcode = "Vpa#2026!Privacy202!"
        self.staff_passcode = "UnitStaff#2026!"
        self.req_passcode = "Requester#2026!"

        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")

        self.vpa = UserAccount.objects.create(
            login_id="vpa_tc051",
            full_name="Dr. Elena Mendoza",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_staff = UserAccount.objects.create(
            login_id="sup_tc051",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS standard form.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="req_tc051_secret",
            full_name="Prof. Confidential Requester",
            passcode_hash=hash_passcode(self.req_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.crew = CrewMember.objects.create(
            full_name="Hidden Crew Specialist",
            trade=CrewMember.Trade.PLUMBING,
            maintenance_level=3,
            status=CrewMember.Status.OCCUPIED,
            unit=self.unit,
        )
        self.service_request = ServiceRequest.objects.create(
            request_number="SR-2026-05101",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Repair main water line in laboratory.",
            room_number="EB301",
            caller_name="Private Phone Caller",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Repair laboratory main water line",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("2500.00"),
            planned_start=date(2026, 12, 14),
            planned_end=date(2026, 12, 15),
            status=Task.Status.PENDING,
            request=self.service_request,
        )
        TaskAssignment.objects.create(task=self.task, crew=self.crew)
        self.login_url = reverse("core:login")

    def tearDown(self) -> None:
        from django.core.cache import cache

        cache.clear()

    def _login(self, user: UserAccount, passcode: str) -> None:
        self.client.logout()
        resp = self.client.post(
            self.login_url,
            data={"login_id": user.login_id, "passcode": passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def test_tc051_https_redirect_and_pii_free_vpa_unit_view_over_https(self) -> None:
        self._login(self.vpa, self.vpa_passcode)
        unit_view_url = reverse("vpa:unit_view", kwargs={"unit_id": self.unit.unit_id})

        # Non-HTTPS request redirects to HTTPS (IF-009)
        http_resp = self.client.get(unit_view_url, secure=False)
        self.assertEqual(http_resp.status_code, 301)
        self.assertTrue(http_resp["Location"].startswith("https://"))

        # Over HTTPS, VPA Unit View renders records with 0 requester or crew PII
        https_resp = self.client.get(unit_view_url, secure=True)
        self.assertEqual(https_resp.status_code, 200)
        body = https_resp.content.decode("utf-8")
        self.assertIn(self.service_request.request_number, body)
        self.assertIn(self.task.description, body)
        for pii in (
            self.requester.full_name,
            self.requester.login_id,
            self.crew.full_name,
            self.service_request.caller_name,
        ):
            self.assertNotIn(pii, body)

    def test_tc051_deletion_blocked_and_state_changes_audited_atomically(self) -> None:
        from core.models import ServiceRequestDeletionError
        from unit.services import TaskStartError, mark_task_started

        self._login(self.vpa, self.vpa_passcode)
        delete_url = reverse(
            "core:service_request_delete",
            kwargs={"request_id": self.service_request.request_id},
        )
        resp = self.client.delete(delete_url, secure=True)
        self.assertEqual(resp.status_code, 403)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                action=AuditLogEntry.Action.DENIED_DELETION,
                user=self.vpa,
                request=self.service_request,
            ).exists()
        )
        with self.assertRaises(ServiceRequestDeletionError):
            self.service_request.delete()
        self.assertTrue(
            ServiceRequest.objects.filter(
                request_id=self.service_request.request_id
            ).exists()
        )

        # Atomic rollback when audit write fails on state change
        with patch(
            "unit.services.AuditLogEntry.objects.create",
            side_effect=DatabaseError("simulated audit failure"),
        ):
            with self.assertRaises(TaskStartError):
                mark_task_started(actor=self.unit_staff, task=self.task)
        self.task.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.PENDING)

    def test_tc051_registration_privacy_consent_and_one_year_read_notification_pruning(self) -> None:
        from datetime import timedelta
        from io import StringIO

        from django.core.management import call_command
        from django.utils import timezone

        # 1. Registration requires privacy consent (FR-011 / RA 10173)
        register_url = reverse("requester:register")
        no_consent = self.client.post(
            register_url,
            data={
                "login_id": "FAC-TC051-NO",
                "full_name": "Prof. No Consent",
                "passcode": "ConsentPass#202",
                "affiliation": "College of Engineering",
                "office": str(self.office.office_id),
            },
            secure=True,
        )
        self.assertEqual(no_consent.status_code, 400)
        self.assertFalse(UserAccount.objects.filter(login_id="FAC-TC051-NO").exists())

        with_consent = self.client.post(
            register_url,
            data={
                "login_id": "FAC-TC051-OK",
                "full_name": "Prof. With Consent",
                "passcode": "ConsentPass#202",
                "affiliation": "College of Engineering",
                "office": str(self.office.office_id),
                "privacy_consent": "on",
            },
            secure=True,
        )
        self.assertEqual(with_consent.status_code, 302)
        registered = UserAccount.objects.get(login_id="FAC-TC051-OK")
        self.assertIsNotNone(registered.privacy_consent_at)

        # 2. 1-year read-notification retention pruning (AS-12, DR-056, DR-057, DR-061)
        now = timezone.now()
        old_read = Notification.objects.create(
            message="Old read notification (> 1 year)",
            user=self.requester,
            request=self.service_request,
            created_at=now - timedelta(days=400),
            read_at=now - timedelta(days=366),
        )
        recent_read = Notification.objects.create(
            message="Recent read notification (< 1 year)",
            user=self.requester,
            request=self.service_request,
            created_at=now - timedelta(days=200),
            read_at=now - timedelta(days=100),
        )
        old_unread = Notification.objects.create(
            message="Old unread notification (must be kept)",
            user=self.requester,
            request=self.service_request,
            created_at=now - timedelta(days=400),
            read_at=None,
        )

        stdout = StringIO()
        call_command("prune_read_notifications", stdout=stdout)
        self.assertIn("Pruned 1 read notification(s)", stdout.getvalue())
        self.assertFalse(Notification.objects.filter(pk=old_read.pk).exists())
        self.assertTrue(Notification.objects.filter(pk=recent_read.pk).exists())
        self.assertTrue(Notification.objects.filter(pk=old_unread.pk).exists())


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class LoginCooldownSecurityNFR010TC169Tests(TestCase):
    """TC-169 / NFR-010: Exact 5-second server-side per-account cooldown (not bypassable via refresh) and failed-login AuditLogEntry across VPA (FR-002), Unit Staff (FR-022), and Requester (FR-013)."""

    def setUp(self) -> None:
        from django.core.cache import cache

        cache.clear()
        self.vpa_passcode = "Vpa#2026!Cooldown20!"
        self.staff_passcode = "UnitStaff#2026!"
        self.req_passcode = "Requester#2026!"

        self.office = Office.objects.create(name="College of Engineering")
        self.vpa = UserAccount.objects.create(
            login_id="vpa_tc169",
            full_name="Dr. Elena Mendoza",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_staff = UserAccount.objects.create(
            login_id="sup_tc169",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_staff_other = UserAccount.objects.create(
            login_id="sup_tc169_other",
            full_name="Engr. Clara Reyes",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS standard form.",
            supervisor=self.unit_staff,
            secretary=self.unit_staff_other,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])
        self.unit_staff_other.unit = self.unit
        self.unit_staff_other.save(update_fields=["unit"])

        self.requester = UserAccount.objects.create(
            login_id="req_tc169",
            full_name="Prof. Mario Santos",
            passcode_hash=hash_passcode(self.req_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )

    def tearDown(self) -> None:
        from django.core.cache import cache

        cache.clear()

    def test_tc169_exact_5_second_cooldown_and_audit_logging_across_all_three_logins(self) -> None:
        from datetime import datetime, timedelta, timezone as dt_timezone

        from django.test import Client

        t0 = datetime(2026, 12, 12, 9, 0, 0, tzinfo=dt_timezone.utc)
        t_blocked = t0 + timedelta(seconds=4.9)
        t_expired = t0 + timedelta(seconds=5.0)

        cases = (
            (
                "VPA",
                reverse("vpa:login"),
                "vpa.services.timezone.now",
                self.vpa,
                {"login_id": self.vpa.login_id, "passcode": "WrongPasscode123456!"},
                {"login_id": self.vpa.login_id, "passcode": self.vpa_passcode},
            ),
            (
                "UnitStaff",
                reverse("unit:login"),
                "core.auth.timezone.now",
                self.unit_staff,
                {"login_id": self.unit_staff.login_id, "passcode": "WrongUnitPass!!"},
                {"login_id": self.unit_staff.login_id, "passcode": self.staff_passcode},
            ),
            (
                "Requester",
                reverse("requester:login"),
                "requester.services.timezone.now",
                self.requester,
                {"login_id": self.requester.login_id, "passcode": "WrongReqPass!!!"},
                {"login_id": self.requester.login_id, "passcode": self.req_passcode},
            ),
        )

        for label, login_url, now_patch_target, user, bad_payload, good_payload in cases:
            with self.subTest(role=label):
                client = Client()

                # t = 0.0s: failed login returns 401, triggers 5s cooldown, and logs AuditLogEntry
                with patch(now_patch_target, return_value=t0):
                    fail_resp = client.post(login_url, data=bad_payload, secure=True)
                self.assertEqual(fail_resp.status_code, 401)
                self.assertEqual(fail_resp.get("Retry-After"), "5")
                self.assertTrue(
                    AuditLogEntry.objects.filter(
                        action=AuditLogEntry.Action.DENIED_ACCESS,
                        user=user,
                        new_value=login_url,
                    ).exists()
                )

                # t = +4.9s: even after page refresh AND on a fresh client session, valid passcode is STILL blocked (429)
                fresh_client = Client()
                with patch(now_patch_target, return_value=t_blocked):
                    fresh_client.get(login_url, secure=True)
                    blocked_resp = fresh_client.post(login_url, data=good_payload, secure=True)
                self.assertEqual(blocked_resp.status_code, 429)
                self.assertEqual(blocked_resp.get("Retry-After"), "1")

                # t = +5.0s: cooldown expires; valid login succeeds (302)
                with patch(now_patch_target, return_value=t_expired):
                    ok_resp = fresh_client.post(login_url, data=good_payload, secure=True)
                self.assertEqual(ok_resp.status_code, 302)

    def test_tc169_cooldown_is_scoped_per_account(self) -> None:
        from datetime import datetime, timedelta, timezone as dt_timezone

        t0 = datetime(2026, 12, 12, 10, 0, 0, tzinfo=dt_timezone.utc)
        t_during = t0 + timedelta(seconds=2)
        unit_login_url = reverse("unit:login")

        with patch("core.auth.timezone.now", return_value=t0):
            fail_resp = self.client.post(
                unit_login_url,
                data={"login_id": self.unit_staff.login_id, "passcode": "WrongUnitPass!!"},
                secure=True,
            )
        self.assertEqual(fail_resp.status_code, 401)

        # Different account on the same login screen is unaffected by unit_staff's cooldown
        with patch("core.auth.timezone.now", return_value=t_during):
            other_ok = self.client.post(
                unit_login_url,
                data={"login_id": self.unit_staff_other.login_id, "passcode": self.staff_passcode},
                secure=True,
            )
        self.assertEqual(other_ok.status_code, 302)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RBACAndIDORSecurityNFR011TC170Tests(TestCase):
    """TC-170 / NFR-011: 100% blocking of cross-role URL tampering (FR-001), cross-requester IDOR (FR-018), and cross-unit IDOR, with Denied access audit logging (DR-051)."""

    def setUp(self) -> None:
        from django.core.cache import cache

        cache.clear()
        self.vpa_passcode = "Vpa#2026!RbacIdor20!"
        self.staff_passcode = "UnitStaff#2026!"
        self.req_passcode = "Requester#2026!"

        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")

        self.vpa = UserAccount.objects.create(
            login_id="vpa_tc170",
            full_name="Dr. Elena Mendoza",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_a_staff = UserAccount.objects.create(
            login_id="sup_a_tc170",
            full_name="Engr. Ramon Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_b_staff = UserAccount.objects.create(
            login_id="sup_b_tc170",
            full_name="Engr. Clara Reyes",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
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

        self.requester_a = UserAccount.objects.create(
            login_id="req_a_tc170",
            full_name="Prof. Mario Santos",
            passcode_hash=hash_passcode(self.req_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.requester_b = UserAccount.objects.create(
            login_id="req_b_tc170",
            full_name="Prof. Luisa Torres",
            passcode_hash=hash_passcode(self.req_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.pending_requester = UserAccount.objects.create(
            login_id="req_pend_tc170",
            full_name="Prof. Pending User",
            passcode_hash=hash_passcode(self.req_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
            office=self.office,
        )
        self.crew_a = CrewMember.objects.create(
            full_name="Lito Navarro",
            trade=CrewMember.Trade.PLUMBING,
            maintenance_level=3,
            status=CrewMember.Status.AVAILABLE,
            unit=self.unit_a,
        )
        self.req_a = ServiceRequest.objects.create(
            request_number="SR-2026-17001",
            job_type=ServiceRequest.JobType.PLUMBING,
            work_category=ServiceRequest.WorkCategory.REPAIR,
            details="Repair laboratory main sink valve.",
            room_number="EB401",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.requester_a,
            office=self.office,
            building=self.building,
            unit=self.unit_a,
        )
        self.task_a = Task.objects.create(
            description="Repair laboratory main sink valve",
            urgency=Task.Urgency.URGENT,
            cost_class=Task.CostClass.AFFORDABLE,
            priority_level=3,
            estimated_total_cost=Decimal("2500.00"),
            planned_start=date(2026, 12, 14),
            planned_end=date(2026, 12, 15),
            status=Task.Status.FINISHED,
            actual_finish=date(2026, 12, 15),
            request=self.req_a,
        )
        self.login_url = reverse("core:login")

    def tearDown(self) -> None:
        from django.core.cache import cache

        cache.clear()

    def _login(self, user: UserAccount, passcode: str) -> None:
        self.client.logout()
        resp = self.client.post(
            self.login_url,
            data={"login_id": user.login_id, "passcode": passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def _assert_blocked_and_audited(
        self,
        *,
        actor: UserAccount,
        method: str,
        url: str,
    ) -> None:
        before = AuditLogEntry.objects.filter(
            action=AuditLogEntry.Action.DENIED_ACCESS,
            user=actor,
        ).count()
        if method == "GET":
            resp = self.client.get(url, secure=True)
        else:
            resp = self.client.post(url, data={}, secure=True)
        self.assertEqual(resp.status_code, 403, f"Expected 403 for {actor.role} {method} {url}")
        after = AuditLogEntry.objects.filter(
            action=AuditLogEntry.Action.DENIED_ACCESS,
            user=actor,
        ).count()
        self.assertEqual(
            after,
            before + 1,
            f"Expected Denied access audit log for {actor.role} {method} {url}",
        )

    def test_tc170_cross_role_url_tampering_100_percent_blocked_and_audited(self) -> None:
        vpa_endpoints = (
            ("GET", reverse("vpa:dashboard")),
            ("GET", reverse("vpa:approvals")),
            ("GET", reverse("vpa:unit_view", kwargs={"unit_id": self.unit_a.unit_id})),
            ("GET", reverse("vpa:unit_register")),
            ("POST", reverse("vpa:over_budget_approve", kwargs={"request_id": self.req_a.request_id})),
            ("POST", reverse("vpa:over_budget_decline", kwargs={"request_id": self.req_a.request_id})),
            ("POST", reverse("vpa:overtime_approve", kwargs={"task_id": self.task_a.task_id})),
            ("POST", reverse("vpa:overtime_decline", kwargs={"task_id": self.task_a.task_id})),
            ("POST", reverse("vpa:requester_approve", kwargs={"user_id": self.pending_requester.user_id})),
            ("POST", reverse("vpa:requester_reject", kwargs={"user_id": self.pending_requester.user_id})),
        )
        unit_endpoints = (
            ("GET", reverse("unit:dashboard")),
            ("GET", reverse("unit:phone_request_encode")),
            ("GET", reverse("unit:task_convert", kwargs={"request_id": self.req_a.request_id})),
            ("GET", reverse("unit:task_reschedule", kwargs={"task_id": self.task_a.task_id})),
            ("GET", reverse("unit:task_assign_crew", kwargs={"task_id": self.task_a.task_id})),
            ("POST", reverse("unit:task_start", kwargs={"task_id": self.task_a.task_id})),
            ("POST", reverse("unit:task_finish", kwargs={"task_id": self.task_a.task_id})),
            ("GET", reverse("unit:task_priority_override", kwargs={"task_id": self.task_a.task_id})),
        )
        crew_crud_endpoints = (
            ("GET", reverse("crew:create")),
            ("GET", reverse("crew:edit", kwargs={"crew_id": self.crew_a.crew_id})),
            ("POST", reverse("crew:remove", kwargs={"crew_id": self.crew_a.crew_id})),
        )
        requester_endpoints = (
            ("GET", reverse("requester:dashboard")),
            ("GET", reverse("requester:request_create")),
            ("GET", reverse("requester:request_detail", kwargs={"request_id": self.req_a.request_id})),
            ("POST", reverse("requester:task_confirm", kwargs={"request_id": self.req_a.request_id})),
            ("POST", reverse("requester:task_deny", kwargs={"request_id": self.req_a.request_id})),
        )

        # Requester cannot access VPA, Unit, or Crew screens
        self._login(self.requester_a, self.req_passcode)
        for method, url in (
            *vpa_endpoints,
            *unit_endpoints,
            *crew_crud_endpoints,
            ("GET", reverse("crew:dashboard")),
            ("GET", reverse("crew:detail", kwargs={"crew_id": self.crew_a.crew_id})),
        ):
            self._assert_blocked_and_audited(actor=self.requester_a, method=method, url=url)

        # Unit Staff cannot access VPA or Requester screens
        self._login(self.unit_a_staff, self.staff_passcode)
        for method, url in (*vpa_endpoints, *requester_endpoints):
            self._assert_blocked_and_audited(actor=self.unit_a_staff, method=method, url=url)

        # VPA cannot access Unit, Requester, or Crew CRUD screens
        self._login(self.vpa, self.vpa_passcode)
        for method, url in (*unit_endpoints, *requester_endpoints, *crew_crud_endpoints):
            self._assert_blocked_and_audited(actor=self.vpa, method=method, url=url)

    def test_tc170_cross_requester_and_cross_unit_idor_100_percent_blocked_and_audited(self) -> None:
        # Cross-requester IDOR: Requester B cannot inspect, confirm, or deny Requester A's request
        self._login(self.requester_b, self.req_passcode)
        for method, url in (
            ("GET", reverse("requester:request_detail", kwargs={"request_id": self.req_a.request_id})),
            ("POST", reverse("requester:task_confirm", kwargs={"request_id": self.req_a.request_id})),
            ("POST", reverse("requester:task_deny", kwargs={"request_id": self.req_a.request_id})),
        ):
            self._assert_blocked_and_audited(actor=self.requester_b, method=method, url=url)

        self.task_a.refresh_from_db()
        self.assertEqual(self.task_a.status, Task.Status.FINISHED)

        # Cross-unit IDOR: Unit B Staff cannot access or mutate Unit A's requests, tasks, or crew
        self._login(self.unit_b_staff, self.staff_passcode)
        for method, url in (
            ("GET", reverse("unit:task_convert", kwargs={"request_id": self.req_a.request_id})),
            ("GET", reverse("unit:task_reschedule", kwargs={"task_id": self.task_a.task_id})),
            ("GET", reverse("unit:task_assign_crew", kwargs={"task_id": self.task_a.task_id})),
            ("POST", reverse("unit:task_start", kwargs={"task_id": self.task_a.task_id})),
            ("POST", reverse("unit:task_finish", kwargs={"task_id": self.task_a.task_id})),
            ("GET", reverse("unit:task_priority_override", kwargs={"task_id": self.task_a.task_id})),
            ("GET", reverse("crew:detail", kwargs={"crew_id": self.crew_a.crew_id})),
            ("GET", reverse("crew:edit", kwargs={"crew_id": self.crew_a.crew_id})),
            ("POST", reverse("crew:remove", kwargs={"crew_id": self.crew_a.crew_id})),
        ):
            self._assert_blocked_and_audited(actor=self.unit_b_staff, method=method, url=url)

        self.assertTrue(CrewMember.objects.filter(crew_id=self.crew_a.crew_id).exists())


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class FrontendShellAndPartialsPhase1Tests(TestCase):
    """Phase 1: Verify Tailwind/HTMX/Alpine shared shell, CSRF hx-headers, zero external CDNs, and partials."""

    def setUp(self) -> None:
        from django.core.cache import cache

        cache.clear()
        self.vpa_passcode = "Vpa#2026!ShellTest1!"
        self.staff_passcode = "UnitStaff#2026!"
        self.req_passcode = "Requester#2026!"

        self.vpa = UserAccount.objects.create(
            login_id="vpa_p1",
            full_name="Dr. Maria Santos",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_staff = UserAccount.objects.create(
            login_id="sup_p1",
            full_name="Ramon Dela Cruz",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            budget_limit=Decimal("100000.00"),
            request_form_details="FMS standard form.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])

        self.office = Office.objects.create(name="College of Computer Studies")
        self.requester = UserAccount.objects.create(
            login_id="req_p1",
            full_name="Prof. Liza Mendoza",
            passcode_hash=hash_passcode(self.req_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )

    def tearDown(self) -> None:
        from django.core.cache import cache

        cache.clear()

    def test_is_htmx_helper(self) -> None:
        from django.test import RequestFactory

        from core.responses import is_htmx

        factory = RequestFactory()
        plain_req = factory.get("/login/")
        self.assertFalse(is_htmx(plain_req))

        hx_req = factory.get("/login/", headers={"HX-Request": "true"})
        self.assertTrue(is_htmx(hx_req))

    def test_login_page_loads_local_assets_csrf_headers_and_no_cdns(self) -> None:
        import re

        resp = self.client.get(reverse("core:login"), secure=True)
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode("utf-8")

        self.assertIn("css/app.css", html)
        self.assertIn("js/vendor/htmx.min.js", html)
        self.assertIn("js/vendor/alpine-collapse.min.js", html)
        self.assertIn("js/vendor/alpine-focus.min.js", html)
        self.assertIn("js/vendor/alpine.min.js", html)
        self.assertIn('hx-headers=\'{"X-CSRFToken":', html)

        external_tags = re.findall(r"<(?:script|link)\b[^>]*(?:src|href)=[\"']https?://", html, re.IGNORECASE)
        self.assertEqual(external_tags, [])

    def test_app_base_renders_role_isolated_nav_mobile_drawer_and_rail_toggle(self) -> None:
        role_cases = [
            (self.requester, self.req_passcode, reverse("requester:dashboard"), "IF-003", "My requests", "Approvals"),
            (self.unit_staff, self.staff_passcode, reverse("unit:dashboard"), "IF-002", "Overview", "Register a unit"),
            (self.vpa, self.vpa_passcode, reverse("vpa:dashboard"), "IF-001", "Approvals", "New request"),
        ]
        for account, passcode, target_url, expected_if, expected_nav, forbidden_nav in role_cases:
            with self.subTest(role=account.role):
                self.client.logout()
                login_resp = self.client.post(
                    reverse("core:login"),
                    data={"login_id": account.login_id, "passcode": passcode},
                    secure=True,
                )
                self.assertEqual(login_resp.status_code, 302)
                resp = self.client.get(target_url, secure=True)
                self.assertEqual(resp.status_code, 200)
                html = resp.content.decode("utf-8")
                self.assertIn(f'data-interface="{expected_if}"', html)
                self.assertIn('hx-headers=\'{"X-CSRFToken":', html)
                self.assertIn('aria-controls="mobile-nav-drawer"', html)
                self.assertIn('aria-controls="side-nav"', html)
                self.assertIn(expected_nav, html)
                self.assertNotIn(forbidden_nav, html)

    def test_desktop_sidebar_collapse_classes_and_compiled_css_have_no_override_conflict(self) -> None:
        from html.parser import HTMLParser

        class _SidebarParser(HTMLParser):
            def __init__(self) -> None:
                super().__init__()
                self.aside_attrs: dict[str, str | None] | None = None
                self.in_side_nav = False
                self.side_nav_depth = 0
                self.nav_link_attrs: list[dict[str, str | None]] = []

            def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
                attr_map = dict(attrs)
                if tag == "aside" and "desktop-sidebar" in (attr_map.get("class") or "").split():
                    self.aside_attrs = attr_map
                if tag == "nav" and attr_map.get("id") == "side-nav":
                    self.in_side_nav = True
                    self.side_nav_depth = 1
                elif self.in_side_nav:
                    self.side_nav_depth += 1
                    if tag == "a":
                        self.nav_link_attrs.append(attr_map)

            def handle_endtag(self, tag: str) -> None:
                if self.in_side_nav:
                    self.side_nav_depth -= 1
                    if self.side_nav_depth <= 0:
                        self.in_side_nav = False

        self.client.logout()
        login_resp = self.client.post(
            reverse("core:login"),
            data={"login_id": self.vpa.login_id, "passcode": self.vpa_passcode},
            secure=True,
        )
        self.assertEqual(login_resp.status_code, 302)
        resp = self.client.get(reverse("vpa:dashboard"), secure=True)
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode("utf-8")

        parser = _SidebarParser()
        parser.feed(html)

        self.assertIsNotNone(parser.aside_attrs)
        assert parser.aside_attrs is not None
        aside_static_classes = (parser.aside_attrs.get("class") or "").split()
        self.assertNotIn("w-64", aside_static_classes)
        self.assertEqual(
            parser.aside_attrs.get(":class"),
            "railCollapsed ? 'w-20' : 'w-64'",
        )

        self.assertGreater(len(parser.nav_link_attrs), 0)
        for link_attrs in parser.nav_link_attrs:
            static_classes = (link_attrs.get("class") or "").split()
            self.assertNotIn("px-4", static_classes)
            self.assertEqual(
                link_attrs.get(":class"),
                "railCollapsed ? 'justify-center px-0' : 'px-4'",
            )

        css_path = Path(settings.BASE_DIR) / "static" / "css" / "app.css"
        css = css_path.read_text(encoding="utf-8")
        utilities_idx = css.find("@layer utilities{")
        base_idx = css.find("@layer base{")
        collapsed_rule = "html.rail-collapsed .desktop-sidebar{width:5rem}"
        collapsed_idx = css.find(collapsed_rule)

        self.assertNotEqual(utilities_idx, -1)
        self.assertNotEqual(collapsed_idx, -1)
        self.assertGreater(collapsed_idx, utilities_idx)
        if base_idx != -1 and base_idx < utilities_idx:
            self.assertFalse(base_idx < collapsed_idx < utilities_idx)

        self.assertIn("html.rail-collapsed .desktop-rail-toggle svg{rotate:180deg}", css)
        self.assertNotIn("desktop-rail-toggle svg{transform:rotate(180deg)}", css)

    def test_shared_partials_render_accessible_markup(self) -> None:
        from django.template.loader import render_to_string

        badge_html = render_to_string("core/partials/_status_badge.html", {"status": "In Progress"})
        self.assertIn("In Progress", badge_html)
        self.assertIn('aria-hidden="true"', badge_html)

        priority_html = render_to_string("core/partials/_priority_badge.html", {"level": 4})
        self.assertIn("Priority 4", priority_html)
        self.assertIn("text-st-red", priority_html)

        toast_html = render_to_string(
            "core/partials/_toast_container.html",
            {"toast_message": "Saved successfully.", "toast_level": "success", "oob": True},
        )
        self.assertIn('id="toast-container"', toast_html)
        self.assertIn('hx-swap-oob="beforeend"', toast_html)
        self.assertIn('role="status"', toast_html)
        self.assertIn("Saved successfully.", toast_html)

        pager_html = render_to_string(
            "core/partials/_pagination.html",
            {
                "summary": "Page 2 of 3",
                "prev_url": "?page=1",
                "next_url": "?page=3",
                "hx_target": "#requests-list-region",
            },
        )
        self.assertIn('hx-get="?page=1"', pager_html)
        self.assertIn('hx-target="#requests-list-region"', pager_html)
        self.assertIn('hx-push-url="true"', pager_html)

        pass_html = render_to_string(
            "core/partials/passcode_field.html",
            {"field_id": "id_passcode", "name": "passcode", "label": "Passcode", "maxlength": 15, "invalid": True},
        )
        self.assertIn('data-invalid="true"', pass_html)
        self.assertIn('aria-invalid="true"', pass_html)
        self.assertIn('aria-controls="id_passcode"', pass_html)
        self.assertIn("x-model=\"val\"", pass_html)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class Phase2AuthAndOnboardingTemplatesTests(TestCase):
    """Phase 2: Verify modernized auth/onboarding templates, Alpine submit state, and invalid hooks."""

    def tearDown(self) -> None:
        from django.core.cache import cache

        cache.clear()

    def test_auth_pages_render_expected_passcode_lengths_and_alpine_submit_state(self) -> None:
        core_resp = self.client.get(reverse("core:login"), secure=True)
        self.assertEqual(core_resp.status_code, 200)
        core_html = core_resp.content.decode("utf-8")
        self.assertIn('name="login_id"', core_html)
        self.assertIn('name="passcode"', core_html)
        self.assertIn("x-data=\"{ submitting: false }\"", core_html)
        self.assertIn(':aria-busy="String(submitting)"', core_html)

        unit_resp = self.client.get(reverse("unit:login"), secure=True)
        self.assertEqual(unit_resp.status_code, 200)
        unit_html = unit_resp.content.decode("utf-8")
        self.assertIn("data-unit-login-form", unit_html)
        self.assertIn('id="unit-login-status"', unit_html)
        self.assertIn('maxlength="15"', unit_html)
        self.assertIn("x-data=\"{ submitting: false }\"", unit_html)
        self.assertNotIn("unit-login.js", unit_html)

        req_login_resp = self.client.get(reverse("requester:login"), secure=True)
        self.assertEqual(req_login_resp.status_code, 200)
        req_login_html = req_login_resp.content.decode("utf-8")
        self.assertIn('maxlength="15"', req_login_html)
        self.assertIn("x-data=\"{ submitting: false }\"", req_login_html)

        reg_resp = self.client.get(reverse("requester:register"), secure=True)
        self.assertEqual(reg_resp.status_code, 200)
        reg_html = reg_resp.content.decode("utf-8")
        self.assertIn('maxlength="15"', reg_html)
        self.assertIn('minlength="15"', reg_html)
        self.assertIn('name="privacy_consent"', reg_html)
        self.assertIn("RA 10173 Data Privacy Consent", reg_html)

        vpa_resp = self.client.get(reverse("vpa:login"), secure=True)
        self.assertEqual(vpa_resp.status_code, 200)
        vpa_html = vpa_resp.content.decode("utf-8")
        self.assertIn('maxlength="20"', vpa_html)
        self.assertIn("x-data=\"{ submitting: false }\"", vpa_html)

    def test_invalid_auth_and_registration_posts_preserve_accessibility_hooks(self) -> None:
        cases = [
            (reverse("core:login"), {"login_id": "unknown-core", "passcode": "badpass"}, 401),
            (reverse("requester:login"), {"login_id": "unknown-req", "passcode": "badpass"}, 401),
            (reverse("unit:login"), {"login_id": "unknown-unit", "passcode": "badpass"}, 401),
            (reverse("vpa:login"), {"passcode": "short"}, 401),
            (
                reverse("requester:register"),
                {
                    "login_id": "",
                    "full_name": "",
                    "affiliation": "",
                    "office": "",
                    "passcode": "short",
                },
                400,
            ),
        ]
        for url, payload, expected_status in cases:
            with self.subTest(url=url):
                resp = self.client.post(url, data=payload, secure=True)
                self.assertEqual(resp.status_code, expected_status)
                html = resp.content.decode("utf-8")
                self.assertIn('data-invalid="true"', html)
                self.assertIn('role="alert"', html)


