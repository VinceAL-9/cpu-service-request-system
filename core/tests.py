"""Unit tests for the core 11-entity SRS v3.1 schema, app isolation, immutability, audit log, and Asia/Manila timezones."""

import ast
from datetime import datetime, timezone as dt_timezone
from pathlib import Path
from unittest.mock import patch
from zoneinfo import ZoneInfo

from django.conf import settings
from django.contrib import admin
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.db import DatabaseError, IntegrityError, connection, models, transaction
from django.db.models import ProtectedError
from django.http import HttpRequest, HttpResponse
from django.template.loader import render_to_string
from django.test import RequestFactory, SimpleTestCase, TestCase, override_settings
from django.urls import reverse

from core.audit import (
    AUDITED_OPERATIONAL_ACTIONS,
    AuditWriteError,
    format_audit_timestamp,
    record_audit_entry,
    run_audited_transaction,
)
from core.auth import (
    ACCESS_DENIED_MESSAGE,
    hash_passcode,
    role_required,
)
from core.models import (
    SERVICE_REQUEST_DELETION_FORBIDDEN_MESSAGE,
    AuditLogEntry,
    Building,
    CrewMember,
    Notification,
    Office,
    PlumbingArea,
    PriorityLevel,
    RequestPhoto,
    ServiceRequest,
    ServiceRequestDeletionError,
    Task,
    TaskAssignment,
    Unit,
    UserAccount,
)
from core.notifications import format_task_finished_notification_message
from core.responses import is_htmx
from core.templatetags.ui import format_manila_datetime

USER_CLASS_APPS = frozenset({"vpa", "director", "unit", "requester", "crew"})
MANILA_TZ = ZoneInfo("Asia/Manila")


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
    """Verify vpa/, director/, unit/, requester/, and crew/ communicate only via core/ and config/."""

    def test_user_class_apps_do_not_import_each_other(self) -> None:
        base_dir = Path(settings.BASE_DIR)
        for app_name in sorted(USER_CLASS_APPS):
            forbidden = USER_CLASS_APPS - {app_name}
            app_dir = base_dir / app_name
            self.assertTrue(app_dir.is_dir(), f"Missing user-class app directory: {app_name}")

            for py_file in sorted(app_dir.rglob("*.py")):
                with self.subTest(app=app_name, file=str(py_file.relative_to(base_dir))):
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
    """Verify SRS v3.1 field validators, DB check constraints, and PROTECT immutability."""

    def setUp(self) -> None:
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building", plumbing_area=PlumbingArea.A)
        self.supervisor = UserAccount.objects.create(
            login_id="sup001",
            given_name="Juan",
            family_name="Dela Cruz",
            passcode_hash=hash_passcode("UnitPass#2026"),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
        )
        self.requester = UserAccount.objects.create(
            login_id="req001",
            given_name="Maria",
            family_name="Santos-Reyes",
            passcode_hash=hash_passcode("ReqPass#2026"),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            office=self.office,
        )
        self.unit = Unit.objects.create(
            name="Building and Grounds Maintenance",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="Standard maintenance intake form.",
            supervisor=self.supervisor,
        )
        self.crew = CrewMember.objects.create(
            given_name="Pedro",
            family_name="Gomez",
            maintenance_level=2,
            plumbing_area=PlumbingArea.A,
            unit=self.unit,
        )
        self.service_request = ServiceRequest.objects.create(
            request_number="SR-2026-00001",
            details="Leaking sink pipe under second floor restroom.",
            room_number="204",
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Replace corroded P-trap and tighten compression joint.",
            priority_level=PriorityLevel.ORANGE,
            planned_start=datetime(2026, 12, 1, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 12, 2, 17, 0, tzinfo=MANILA_TZ),
            request=self.service_request,
        )

    def test_name_validator_rejects_digits(self) -> None:
        user = UserAccount(
            login_id="bad001",
            given_name="Juan 123",
            family_name="Dela Cruz",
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
        self.assertIs(Task._meta.get_field("request").remote_field.on_delete, models.PROTECT)

    def test_task_constraints_and_priority_rank_sync(self) -> None:
        self.assertEqual(self.task.priority_rank, 3)
        self.task.priority_level = PriorityLevel.RED
        self.task.save(update_fields=["priority_level"])
        self.task.refresh_from_db()
        self.assertEqual(self.task.priority_rank, 4)
        self.assertIsNone(self.task.satisfaction_rating)

        sr2 = ServiceRequest.objects.create(
            request_number="SR-2026-00002",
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
                    priority_level=PriorityLevel.BLUE,
                    planned_start=datetime(2026, 12, 5, 10, 0, tzinfo=MANILA_TZ),
                    planned_end=datetime(2026, 12, 4, 9, 0, tzinfo=MANILA_TZ),
                    request=sr2,
                )

        sr3 = ServiceRequest.objects.create(
            request_number="SR-2026-00003",
            details="Invalid rating constraint check.",
            room_number="102",
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                Task.objects.create(
                    description="Out of range star rating",
                    priority_level=PriorityLevel.YELLOW,
                    satisfaction_rating=6,
                    planned_start=datetime(2026, 12, 5, 8, 0, tzinfo=MANILA_TZ),
                    planned_end=datetime(2026, 12, 6, 17, 0, tzinfo=MANILA_TZ),
                    request=sr3,
                )

    def test_crew_level_and_photo_size_check_constraints(self) -> None:
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                CrewMember.objects.create(
                    given_name="Invalid",
                    family_name="Crew",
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
class ServiceRequestDeletionBlockTC041Tests(TestCase):
    """TC-041: Block ServiceRequest deletion across all 4 roles, ORM, Admin, and DB trigger (FR-041, BR-29, NFR-019)."""

    def setUp(self) -> None:
        cache.clear()
        self.vpa_passcode = "Vpa#2026!NoDelete"
        self.director_passcode = "Director#2026!"
        self.staff_passcode = "UnitStaff#2026!"
        self.req_passcode = "Requester#2026!"

        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")
        self.vpa = UserAccount.objects.create(
            login_id="vpa_tc041",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.director = UserAccount.objects.create(
            login_id="dir_tc041",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hash_passcode(self.director_passcode),
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_staff = UserAccount.objects.create(
            login_id="sup_tc041",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS standard form.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])
        self.requester = UserAccount.objects.create(
            login_id="req_tc041",
            given_name="Mario",
            family_name="Santos",
            passcode_hash=hash_passcode(self.req_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.service_request = ServiceRequest.objects.create(
            request_number="SR-2026-04101",
            details="Repair main drainage pipe in laboratory.",
            room_number="EB109",
            status=ServiceRequest.Status.SUBMITTED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.login_url = reverse("core:login")
        self.core_delete_url = reverse("core:service_request_delete", kwargs={"request_id": self.service_request.request_id})
        self.requester_delete_url = reverse("requester:request_delete", kwargs={"request_id": self.service_request.request_id})
        self.requester_detail_url = reverse("requester:request_detail", kwargs={"request_id": self.service_request.request_id})

    def tearDown(self) -> None:
        cache.clear()

    def _login(self, user: UserAccount, passcode: str) -> None:
        self.client.logout()
        resp = self.client.post(self.login_url, data={"login_id": user.login_id, "passcode": passcode}, secure=True)
        self.assertEqual(resp.status_code, 302)

    def test_tc041_http_deletion_blocked_for_all_four_roles_and_logged(self) -> None:
        role_cases = (
            (self.vpa, self.vpa_passcode),
            (self.director, self.director_passcode),
            (self.unit_staff, self.staff_passcode),
            (self.requester, self.req_passcode),
        )
        for actor, passcode in role_cases:
            with self.subTest(role=actor.role):
                self._login(actor, passcode)
                for url in (self.core_delete_url, self.requester_delete_url):
                    for method in (self.client.get, self.client.post, self.client.delete):
                        resp = method(url, secure=True)
                        self.assertEqual(resp.status_code, 403)
                        self.assertEqual(resp.content.decode("utf-8"), SERVICE_REQUEST_DELETION_FORBIDDEN_MESSAGE)

                entries = AuditLogEntry.objects.filter(
                    action=AuditLogEntry.Action.DENIED_DELETION,
                    user=actor,
                    request=self.service_request,
                )
                self.assertEqual(entries.count(), 6)
                entry = entries.first()
                assert entry is not None
                self.assertRegex(format_audit_timestamp(entry.logged_at), r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC\+08:00$")

        self._login(self.requester, self.req_passcode)
        detail_delete = self.client.delete(self.requester_detail_url, secure=True)
        self.assertEqual(detail_delete.status_code, 403)
        self.assertEqual(detail_delete.content.decode("utf-8"), SERVICE_REQUEST_DELETION_FORBIDDEN_MESSAGE)
        self.assertTrue(ServiceRequest.objects.filter(request_id=self.service_request.request_id).exists())

    def test_tc041_orm_model_queryset_and_admin_delete_blocked(self) -> None:
        with self.assertRaises(ServiceRequestDeletionError):
            self.service_request.delete()
        with self.assertRaises(ServiceRequestDeletionError):
            ServiceRequest.objects.filter(request_id=self.service_request.request_id).delete()
        model_admin = admin.site._registry[ServiceRequest]
        fake_req = RequestFactory().get("/admin/core/servicerequest/")
        self.assertFalse(model_admin.has_delete_permission(fake_req, self.service_request))
        self.assertTrue(ServiceRequest.objects.filter(request_id=self.service_request.request_id).exists())

    def test_tc041_database_trigger_blocks_raw_sql_delete(self) -> None:
        with self.assertRaises((DatabaseError, IntegrityError)):
            with transaction.atomic():
                with connection.cursor() as cursor:
                    cursor.execute(
                        "DELETE FROM service_request WHERE request_id = %s",
                        [self.service_request.request_id],
                    )
        self.assertTrue(ServiceRequest.objects.filter(request_id=self.service_request.request_id).exists())


class TransactionalAuditLogTC210Tests(TestCase):
    """TC-210: Atomic AuditLogEntry creation across SRS v3.1 actions with UTC+08:00 timestamps and rollback (FR-075, NFR-019)."""

    def setUp(self) -> None:
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")
        self.vpa = UserAccount.objects.create(
            login_id="vpa_tc210",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hash_passcode("Vpa#2026!AuditTest"),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_staff = UserAccount.objects.create(
            login_id="sup_tc210",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hash_passcode("UnitStaff#2026!"),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS standard form.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])
        self.requester = UserAccount.objects.create(
            login_id="req_tc210",
            given_name="Mario",
            family_name="Santos",
            passcode_hash=hash_passcode("Requester#2026!"),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.crew = CrewMember.objects.create(
            given_name="Lito",
            family_name="Navarro",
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
        priority_level: str = PriorityLevel.YELLOW,
    ) -> tuple[ServiceRequest, Task]:
        req = ServiceRequest.objects.create(
            request_number=f"SR-2026-210{self._req_counter:02d}",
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
            priority_level=priority_level,
            planned_start=datetime(2026, 12, 14, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 12, 15, 17, 0, tzinfo=MANILA_TZ),
            status=task_status,
            request=req,
        )
        return req, task

    def _assert_audit_fields(self, entry: AuditLogEntry, *, actor: UserAccount, action: str, service_request: ServiceRequest) -> None:
        self.assertEqual(entry.user_id, actor.user_id)
        self.assertEqual(entry.action, action)
        self.assertEqual(entry.request_id, service_request.request_id)
        self.assertTrue(entry.old_value)
        self.assertTrue(entry.new_value)
        self.assertRegex(format_audit_timestamp(entry.logged_at), r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC\+08:00$")

    def test_tc210_all_v31_operational_actions_audited_in_manila_time(self) -> None:
        from unit.services import assign_available_crew_to_task, mark_task_started, reschedule_task_dates
        from vpa.services import approve_escalated_request

        expected_actions = {
            AuditLogEntry.Action.STATUS_CHANGE,
            AuditLogEntry.Action.TRIAGE_ROUTING,
            AuditLogEntry.Action.MANUAL_ESCALATION,
            AuditLogEntry.Action.CREW_ASSIGNMENT,
            AuditLogEntry.Action.CREW_PULL_OUT,
            AuditLogEntry.Action.DATE_CHANGE,
            AuditLogEntry.Action.PRIORITY_OVERRIDE,
            AuditLogEntry.Action.TASK_EDIT,
            AuditLogEntry.Action.DIRECTOR_DECISION,
            AuditLogEntry.Action.VPA_DECISION,
            AuditLogEntry.Action.VPA_OVERRIDE,
            AuditLogEntry.Action.UNIT_MANAGEMENT,
        }
        self.assertEqual(AUDITED_OPERATIONAL_ACTIONS, expected_actions)

        req_s, task_s = self._create_request_and_task()
        mark_task_started(actor=self.unit_staff, task=task_s)
        self._assert_audit_fields(
            AuditLogEntry.objects.get(action=AuditLogEntry.Action.STATUS_CHANGE, request=req_s),
            actor=self.unit_staff,
            action=AuditLogEntry.Action.STATUS_CHANGE,
            service_request=req_s,
        )

        req_c, task_c = self._create_request_and_task()
        assign_available_crew_to_task(actor=self.unit_staff, task=task_c, crew_id=self.crew.crew_id)
        self._assert_audit_fields(
            AuditLogEntry.objects.get(action=AuditLogEntry.Action.CREW_ASSIGNMENT, request=req_c),
            actor=self.unit_staff,
            action=AuditLogEntry.Action.CREW_ASSIGNMENT,
            service_request=req_c,
        )

        req_d, task_d = self._create_request_and_task()
        reschedule_task_dates(
            actor=self.unit_staff,
            task=task_d,
            planned_start=datetime(2026, 12, 16, 9, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 12, 17, 16, 30, tzinfo=MANILA_TZ),
            reason="Parts delivery shifted.",
        )
        date_entry = AuditLogEntry.objects.get(action=AuditLogEntry.Action.DATE_CHANGE, request=req_d)
        self._assert_audit_fields(date_entry, actor=self.unit_staff, action=AuditLogEntry.Action.DATE_CHANGE, service_request=req_d)
        self.assertIn("UTC+08:00", date_entry.new_value)

        req_p, task_p = self._create_request_and_task(priority_level=PriorityLevel.YELLOW)

        def _override() -> tuple[Task, str, str, ServiceRequest]:
            task_p.priority_level = PriorityLevel.RED
            task_p.save(update_fields=["priority_level"])
            return task_p, "Yellow", "Red", req_p

        _, prio_entry = run_audited_transaction(
            actor=self.unit_staff,
            action=AuditLogEntry.Action.PRIORITY_OVERRIDE,
            operation=_override,
        )
        self._assert_audit_fields(prio_entry, actor=self.unit_staff, action=AuditLogEntry.Action.PRIORITY_OVERRIDE, service_request=req_p)

        req_v, _ = self._create_request_and_task(
            req_status=ServiceRequest.Status.FOR_APPROVAL,
            task_status=Task.Status.AWAITING_APPROVAL,
        )
        approve_escalated_request(vpa_user=self.vpa, request_id=req_v.request_id)
        self._assert_audit_fields(
            AuditLogEntry.objects.get(action=AuditLogEntry.Action.VPA_DECISION, request=req_v),
            actor=self.vpa,
            action=AuditLogEntry.Action.VPA_DECISION,
            service_request=req_v,
        )

    def test_tc210_audit_write_failure_rolls_back_underlying_mutation(self) -> None:
        from unit.services import TaskStartError, mark_task_started

        req_p, task_p = self._create_request_and_task(priority_level=PriorityLevel.YELLOW)

        def _override_fail() -> tuple[Task, str, str, ServiceRequest]:
            task_p.priority_level = PriorityLevel.RED
            task_p.save(update_fields=["priority_level"])
            return task_p, "Yellow", "Red", req_p

        with self.assertLogs("core.audit", level="ERROR"):
            with patch("core.audit.AuditLogEntry.objects.create", side_effect=DatabaseError("audit down")):
                with self.assertRaises(AuditWriteError):
                    run_audited_transaction(
                        actor=self.unit_staff,
                        action=AuditLogEntry.Action.PRIORITY_OVERRIDE,
                        operation=_override_fail,
                    )
        task_p.refresh_from_db()
        self.assertEqual(task_p.priority_level, PriorityLevel.YELLOW)
        self.assertEqual(task_p.priority_rank, 2)
        self.assertFalse(AuditLogEntry.objects.filter(request=req_p).exists())

        req_s, task_s = self._create_request_and_task()
        with patch("unit.services.AuditLogEntry.objects.create", side_effect=DatabaseError("audit down")):
            with self.assertRaises(TaskStartError):
                mark_task_started(actor=self.unit_staff, task=task_s)
        task_s.refresh_from_db()
        self.assertEqual(task_s.status, Task.Status.PENDING)
        self.assertIsNone(task_s.actual_start)

    def test_tc210_reason_required_for_sensitive_actions(self) -> None:
        req, _ = self._create_request_and_task()
        for action in (
            AuditLogEntry.Action.DATE_CHANGE,
            AuditLogEntry.Action.MANUAL_ESCALATION,
            AuditLogEntry.Action.CREW_PULL_OUT,
            AuditLogEntry.Action.VPA_OVERRIDE,
        ):
            with self.subTest(action=action):
                with self.assertRaises(ValueError):
                    record_audit_entry(
                        actor=self.unit_staff,
                        action=action,
                        old_value="old",
                        new_value="new",
                        reason="   ",
                        service_request=req,
                    )


class TimezoneManilaNFR019TC229Tests(TestCase):
    """TC-229 / NFR-019: Verify Asia/Manila (UTC+08:00) DateTimeField storage, parsing, UI, notification, audit, and JS formatting."""

    def test_tc229_settings_and_formatters_use_asia_manila(self) -> None:
        from unit.forms import TaskConversionForm

        self.assertEqual(settings.TIME_ZONE, "Asia/Manila")
        self.assertTrue(settings.USE_TZ)

        utc_dt = datetime(2026, 12, 27, 1, 30, 45, tzinfo=dt_timezone.utc)
        self.assertEqual(format_manila_datetime(utc_dt), "2026-12-27 09:30 (UTC+08:00)")
        self.assertEqual(format_audit_timestamp(utc_dt), "2026-12-27 09:30:45 UTC+08:00")

        notif_msg = format_task_finished_notification_message(
            request_number="SR-2026-00001",
            task_id=7,
            task_description="Fix pipe",
            finished_at=utc_dt,
        )
        self.assertIn("2026-12-27 09:30 (UTC+08:00)", notif_msg)

        form = TaskConversionForm(
            data={
                "description": "Replace faucet valve",
                "priority_level": PriorityLevel.RED,
                "planned_start": "2026-12-28T08:00",
                "planned_end": "2026-12-29T17:00",
            }
        )
        self.assertTrue(form.is_valid(), form.errors)
        start_utc = form.cleaned_data["planned_start"].astimezone(dt_timezone.utc)
        self.assertEqual((start_utc.day, start_utc.hour, start_utc.minute), (28, 0, 0))

        js_text = (Path(settings.BASE_DIR) / "static" / "js" / "task-display.js").read_text(encoding="utf-8")
        self.assertIn('timeZone: "Asia/Manila"', js_text)
        self.assertIn("(UTC+08:00)", js_text)
        self.assertNotIn("task.urgency", js_text)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class FrontendShellAndPartialsPhase1Tests(TestCase):
    """Verify Tailwind/HTMX/Alpine shared shell, CSRF hx-headers, zero external CDNs, and v3.1 partials."""

    def setUp(self) -> None:
        cache.clear()
        self.vpa_passcode = "Vpa#2026!ShellTest"
        self.director_passcode = "Dir#2026!ShellTest"
        self.staff_passcode = "UnitStaff#2026!"
        self.req_passcode = "Requester#2026!"

        self.vpa = UserAccount.objects.create(
            login_id="vpa_p1",
            given_name="Maria",
            family_name="Santos",
            passcode_hash=hash_passcode(self.vpa_passcode),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.director = UserAccount.objects.create(
            login_id="dir_p1",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hash_passcode(self.director_passcode),
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_staff = UserAccount.objects.create(
            login_id="sup_p1",
            given_name="Ramon",
            family_name="Dela Cruz",
            passcode_hash=hash_passcode(self.staff_passcode),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS standard form.",
            supervisor=self.unit_staff,
        )
        self.unit_staff.unit = self.unit
        self.unit_staff.save(update_fields=["unit"])
        self.office = Office.objects.create(name="College of Computer Studies")
        self.requester = UserAccount.objects.create(
            login_id="req_p1",
            given_name="Liza",
            family_name="Mendoza",
            passcode_hash=hash_passcode(self.req_passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_is_htmx_helper(self) -> None:
        factory = RequestFactory()
        self.assertFalse(is_htmx(factory.get("/login/")))
        self.assertTrue(is_htmx(factory.get("/login/", headers={"HX-Request": "true"})))

    def test_app_base_renders_role_isolated_nav_for_four_roles(self) -> None:
        cases = [
            (self.requester, self.req_passcode, reverse("requester:dashboard"), "IF-012", "My requests"),
            (self.unit_staff, self.staff_passcode, reverse("unit:dashboard"), "IF-013", "Overview"),
            (self.director, self.director_passcode, reverse("director:dashboard"), "IF-011", "Overview"),
            (self.vpa, self.vpa_passcode, reverse("vpa:dashboard"), "IF-011", "Approvals"),
        ]
        for account, passcode, target_url, expected_if, expected_nav in cases:
            with self.subTest(role=account.role):
                self.client.logout()
                resp_login = self.client.post(
                    reverse("core:login"),
                    data={"login_id": account.login_id, "passcode": passcode},
                    secure=True,
                )
                self.assertEqual(resp_login.status_code, 302)
                resp = self.client.get(target_url, secure=True)
                self.assertEqual(resp.status_code, 200)
                html = resp.content.decode("utf-8")
                self.assertIn(f'data-interface="{expected_if}"', html)
                self.assertIn(expected_nav, html)
                self.assertIn('hx-headers=\'{"X-CSRFToken":', html)

    def test_shared_partials_render_v31_markup(self) -> None:
        badge_html = render_to_string("core/partials/_status_badge.html", {"status": "On Leave"})
        self.assertIn("On Leave", badge_html)
        prio_html = render_to_string("core/partials/_priority_badge.html", {"level": PriorityLevel.RED})
        self.assertIn("Red", prio_html)
        self.assertIn("text-st-red", prio_html)
        role_fn = lambda r: HttpResponse("ok")
        with self.assertRaises(ValueError):
            role_required()(role_fn)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class PasscodeSecurityNFR014TC224Tests(TestCase):
    """TC-224 / NFR-014: Unified dynamic passcode policy and 100% salted cryptographic hashing."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Engineering")

    def tearDown(self) -> None:
        cache.clear()

    def test_legacy_fixed_length_constants_are_removed(self) -> None:
        for legacy_name in (
            "VPA_PASSCODE_LENGTH",
            "REQUESTER_PASSCODE_LENGTH",
            "UNIT_STAFF_PASSCODE_LENGTH",
        ):
            self.assertFalse(hasattr(settings, legacy_name), f"Legacy setting {legacy_name} must be removed.")

    def test_validate_passcode_complexity_rules(self) -> None:
        from core.auth import validate_passcode_complexity

        invalid_cases = [
            "Ab1!xyz",         # 7 chars (< 8)
            "A" * 127 + "1!",  # 129 chars (> 128)
            "12345678!",       # missing letter
            "Abcdefgh!",       # missing digit
            "Abcdef12",        # missing symbol
            "Abcd 1234",       # space is not a symbol
        ]
        for candidate in invalid_cases:
            with self.subTest(candidate=candidate):
                self.assertTrue(validate_passcode_complexity(candidate))

        valid_cases = [
            "Abcd123!",        # 8 chars
            "Abcdefg1234567!", # 15 chars
            "Abcdefghij123456789!",  # 20 chars
            "A" * 60 + "123!", # 64 chars
        ]
        for candidate in valid_cases:
            with self.subTest(candidate=candidate):
                self.assertEqual(validate_passcode_complexity(candidate), [])

    def test_hash_passcode_is_salted_and_never_plaintext(self) -> None:
        raw = "Campus#2026!Secure"
        h1 = hash_passcode(raw)
        h2 = hash_passcode(raw)
        self.assertNotEqual(h1, h2)
        self.assertNotIn(raw, h1)
        self.assertTrue(h1.startswith(("pbkdf2_", "argon2")))

        UserAccount.objects.create(
            login_id="HASH-001",
            given_name="Elena",
            family_name="Santos",
            passcode_hash=h1,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        for stored in UserAccount.objects.values_list("passcode_hash", flat=True):
            self.assertNotEqual(stored, raw)
            self.assertTrue(stored.startswith(("pbkdf2_", "argon2")))


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class LoginCooldownSecurityNFR017TC227Tests(TestCase):
    """TC-227 / NFR-017: Exact 5-second per-account login cooldown across all 5 login endpoints."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Science")
        self.vpa_pass = "Vpa#2026!Cd"
        self.dir_pass = "Dir#2026!Cd"
        self.sup_pass = "Sup#2026!Cd"
        self.req_pass = "Req#2026!Cd"
        self.req2_pass = "Req2#2026!Cd"

        self.vpa = UserAccount.objects.create(
            login_id="CD-VPA",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hash_passcode(self.vpa_pass),
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.director = UserAccount.objects.create(
            login_id="CD-DIR",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hash_passcode(self.dir_pass),
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.staff = UserAccount.objects.create(
            login_id="CD-SUP",
            given_name="Ramon",
            family_name="Dela Cruz",
            passcode_hash=hash_passcode(self.sup_pass),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS Cooldown Unit",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.staff,
        )
        self.staff.unit = self.unit
        self.staff.save(update_fields=["unit"])

        self.unlinked_staff = UserAccount.objects.create(
            login_id="CD-NOUNIT",
            given_name="No",
            family_name="Unit",
            passcode_hash=hash_passcode("NoUnit#2026!"),
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            unit=None,
        )

        self.requester = UserAccount.objects.create(
            login_id="CD-REQ1",
            given_name="Liza",
            family_name="Mendoza",
            passcode_hash=hash_passcode(self.req_pass),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.requester2 = UserAccount.objects.create(
            login_id="CD-REQ2",
            given_name="Carla",
            family_name="Lim",
            passcode_hash=hash_passcode(self.req2_pass),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_cooldown_enforced_across_all_five_login_portals_and_scoped_per_account(self) -> None:
        from datetime import timedelta

        base_time = datetime(2026, 12, 28, 9, 0, 0, tzinfo=MANILA_TZ)
        portals = [
            ("core:login", self.vpa, self.vpa_pass),
            ("vpa:login", self.vpa, self.vpa_pass),
            ("director:login", self.director, self.dir_pass),
            ("unit:login", self.staff, self.sup_pass),
            ("requester:login", self.requester, self.req_pass),
        ]
        for url_name, account, good_pass in portals:
            with self.subTest(portal=url_name, login_id=account.login_id):
                cache.clear()
                self.client.logout()
                with patch("core.auth.timezone.now", return_value=base_time):
                    fail = self.client.post(
                        reverse(url_name),
                        data={"login_id": account.login_id, "passcode": "Wrong#Pass1"},
                        secure=True,
                    )
                self.assertEqual(fail.status_code, 401)
                self.assertEqual(fail.get("Retry-After"), "5")
                self.assertTrue(
                    AuditLogEntry.objects.filter(
                        user=account,
                        action=AuditLogEntry.Action.DENIED_ACCESS,
                    ).exists()
                )

                # Blocked at +4.9s even with valid passcode
                with patch("core.auth.timezone.now", return_value=base_time + timedelta(seconds=4.9)):
                    blocked = self.client.post(
                        reverse(url_name),
                        data={"login_id": account.login_id, "passcode": good_pass},
                        secure=True,
                    )
                self.assertEqual(blocked.status_code, 429)
                self.assertTrue(blocked.has_header("Retry-After"))

                # Succeeds at +5.0s
                with patch("core.auth.timezone.now", return_value=base_time + timedelta(seconds=5.0)):
                    ok = self.client.post(
                        reverse(url_name),
                        data={"login_id": account.login_id, "passcode": good_pass},
                        secure=True,
                    )
                self.assertEqual(ok.status_code, 302)

    def test_cross_portal_cooldown_and_per_account_isolation(self) -> None:
        from datetime import timedelta

        base_time = datetime(2026, 12, 28, 9, 10, 0, tzinfo=MANILA_TZ)
        with patch("core.auth.timezone.now", return_value=base_time):
            self.assertEqual(
                self.client.post(
                    reverse("requester:login"),
                    data={"login_id": self.requester.login_id, "passcode": "Bad#Pass1"},
                    secure=True,
                ).status_code,
                401,
            )
            # Requester 1 blocked on shared /login/
            blocked = self.client.post(
                reverse("core:login"),
                data={"login_id": self.requester.login_id, "passcode": self.req_pass},
                secure=True,
            )
            self.assertEqual(blocked.status_code, 429)

            # Requester 2 on the same portal is unaffected
            ok_other = self.client.post(
                reverse("requester:login"),
                data={"login_id": self.requester2.login_id, "passcode": self.req2_pass},
                secure=True,
            )
            self.assertEqual(ok_other.status_code, 302)

        # Unlinked unit staff blocked on shared /login/ too
        self.client.logout()
        with patch("core.auth.timezone.now", return_value=base_time + timedelta(seconds=10)):
            no_unit = self.client.post(
                reverse("core:login"),
                data={"login_id": self.unlinked_staff.login_id, "passcode": "NoUnit#2026!"},
                secure=True,
            )
        self.assertEqual(no_unit.status_code, 401)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.unlinked_staff,
                action=AuditLogEntry.Action.DENIED_ACCESS,
            ).exists()
        )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RoleBasedAccessControlTC181Tests(TestCase):
    """TC-181 / FR-046: 4-role isolated landing screens and navigation links."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Engineering")
        self.passcode = "Role#2026!Test"
        hashed = hash_passcode(self.passcode)
        self.vpa = UserAccount.objects.create(
            login_id="RBAC-VPA",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hashed,
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.director = UserAccount.objects.create(
            login_id="RBAC-DIR",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.staff = UserAccount.objects.create(
            login_id="RBAC-SUP",
            given_name="Ramon",
            family_name="Dela Cruz",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS RBAC Unit",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS intake form.",
            supervisor=self.staff,
        )
        self.staff.unit = self.unit
        self.staff.save(update_fields=["unit"])
        self.requester = UserAccount.objects.create(
            login_id="RBAC-REQ",
            given_name="Liza",
            family_name="Santos",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_four_roles_land_on_designated_interfaces_with_isolated_nav(self) -> None:
        cases = [
            (
                self.vpa,
                reverse("vpa:dashboard"),
                "IF-011",
                (reverse("vpa:dashboard"), reverse("vpa:approvals"), reverse("vpa:unit_register")),
                (reverse("unit:dashboard"), reverse("requester:dashboard"), reverse("crew:dashboard")),
            ),
            (
                self.director,
                reverse("director:dashboard"),
                "IF-011",
                (reverse("director:dashboard"), reverse("director:approvals")),
                (reverse("vpa:unit_register"), reverse("unit:dashboard"), reverse("requester:dashboard"), reverse("crew:dashboard")),
            ),
            (
                self.staff,
                reverse("unit:dashboard"),
                "IF-013",
                (reverse("unit:dashboard"), reverse("crew:dashboard")),
                (reverse("vpa:dashboard"), reverse("director:dashboard"), reverse("requester:dashboard")),
            ),
            (
                self.requester,
                reverse("requester:dashboard"),
                "IF-012",
                (reverse("requester:dashboard"), reverse("requester:request_create")),
                (reverse("vpa:dashboard"), reverse("director:dashboard"), reverse("unit:dashboard"), reverse("crew:dashboard")),
            ),
        ]
        for account, expected_url, expected_if, allowed_hrefs, forbidden_hrefs in cases:
            with self.subTest(role=account.role):
                self.client.logout()
                login_resp = self.client.post(
                    reverse("core:login"),
                    data={"login_id": account.login_id, "passcode": self.passcode},
                    secure=True,
                )
                self.assertEqual(login_resp.status_code, 302)
                self.assertEqual(login_resp["Location"], expected_url)

                page = self.client.get(expected_url, secure=True)
                self.assertEqual(page.status_code, 200)
                html = page.content.decode("utf-8")
                self.assertIn(f'data-interface="{expected_if}"', html)
                # Extract desktop side-nav block for strict link checks
                nav_start = html.find('id="side-nav"')
                nav_end = html.find("</nav>", nav_start)
                nav_html = html[nav_start:nav_end]
                for href in allowed_hrefs:
                    self.assertIn(f'href="{href}"', nav_html)
                for href in forbidden_hrefs:
                    self.assertNotIn(f'href="{href}"', nav_html)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RBACAndIDORSecurityNFR018TC228Tests(TestCase):
    """TC-228 / NFR-018: 100% cross-role URL tampering and cross-requester/unit IDOR blocking + audit."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Education")
        self.building = Building.objects.create(name="Main Hall")
        self.passcode = "Sec#2026!RBAC"
        hashed = hash_passcode(self.passcode)

        self.vpa = UserAccount.objects.create(
            login_id="SEC-VPA",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hashed,
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.director = UserAccount.objects.create(
            login_id="SEC-DIR",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.staff_a = UserAccount.objects.create(
            login_id="SEC-SUPA",
            given_name="Ramon",
            family_name="Cruz",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.staff_b = UserAccount.objects.create(
            login_id="SEC-SUPB",
            given_name="Nilo",
            family_name="Santos",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit_a = Unit.objects.create(
            name="Unit Alpha",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="Alpha form.",
            supervisor=self.staff_a,
        )
        self.unit_b = Unit.objects.create(
            name="Unit Beta",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="Beta form.",
            supervisor=self.staff_b,
        )
        self.staff_a.unit = self.unit_a
        self.staff_a.save(update_fields=["unit"])
        self.staff_b.unit = self.unit_b
        self.staff_b.save(update_fields=["unit"])

        self.req_a = UserAccount.objects.create(
            login_id="SEC-REQA",
            given_name="Ana",
            family_name="Lim",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.req_b = UserAccount.objects.create(
            login_id="SEC-REQB",
            given_name="Bea",
            family_name="Tan",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.sr_b = ServiceRequest.objects.create(
            request_number="SR-2026-00901",
            details="Broken AC switch inside office.",
            room_number="301",
            requester=self.req_b,
            office=self.office,
            building=self.building,
            unit=self.unit_b,
            status=ServiceRequest.Status.ROUTED,
        )
        self.task_b = Task.objects.create(
            description="Replace AC wall switch",
            priority_level=PriorityLevel.ORANGE,
            planned_start=datetime(2026, 12, 28, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 12, 29, 17, 0, tzinfo=MANILA_TZ),
            status=Task.Status.PENDING,
            request=self.sr_b,
        )
        self.crew_b = CrewMember.objects.create(
            given_name="Pedro",
            family_name="Gomez",
            maintenance_level=2,
            unit=self.unit_b,
        )

    def tearDown(self) -> None:
        cache.clear()

    def _login(self, user: UserAccount) -> None:
        self.client.logout()
        resp = self.client.post(
            reverse("core:login"),
            data={"login_id": user.login_id, "passcode": self.passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)

    def _assert_forbidden_and_audited(self, user: UserAccount, method: str, url: str) -> None:
        before = AuditLogEntry.objects.filter(
            user=user,
            action=AuditLogEntry.Action.DENIED_ACCESS,
        ).count()
        resp = self.client.post(url, secure=True) if method == "POST" else self.client.get(url, secure=True)
        self.assertEqual(resp.status_code, 403, f"Expected 403 for {user.role} {method} {url}, got {resp.status_code}")
        self.assertEqual(resp.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
        after = AuditLogEntry.objects.filter(
            user=user,
            action=AuditLogEntry.Action.DENIED_ACCESS,
        ).count()
        self.assertGreater(after, before, f"Expected Denied access audit log for {user.role} {method} {url}")

    def test_cross_role_matrix_blocks_and_audits_all_unauthorized_routes(self) -> None:
        matrix: list[tuple[UserAccount, list[tuple[str, str]]]] = [
            (
                self.req_a,
                [
                    ("GET", reverse("vpa:dashboard")),
                    ("GET", reverse("director:dashboard")),
                    ("GET", reverse("unit:dashboard")),
                    ("GET", reverse("crew:dashboard")),
                ],
            ),
            (
                self.staff_a,
                [
                    ("GET", reverse("vpa:dashboard")),
                    ("GET", reverse("director:dashboard")),
                    ("GET", reverse("requester:dashboard")),
                ],
            ),
            (
                self.director,
                [
                    ("GET", reverse("vpa:dashboard")),
                    ("GET", reverse("vpa:approvals")),
                    ("GET", reverse("vpa:unit_register")),
                    ("GET", reverse("unit:dashboard")),
                    ("GET", reverse("requester:dashboard")),
                    ("GET", reverse("crew:dashboard")),
                ],
            ),
            (
                self.vpa,
                [
                    ("GET", reverse("unit:dashboard")),
                    ("GET", reverse("requester:dashboard")),
                    ("GET", reverse("crew:dashboard")),
                ],
            ),
        ]
        for user, probes in matrix:
            self._login(user)
            for method, url in probes:
                with self.subTest(role=user.role, method=method, url=url):
                    self._assert_forbidden_and_audited(user, method, url)

    def test_cross_requester_and_cross_unit_idor_blocked_and_audited(self) -> None:
        # Cross-requester IDOR probes
        self._login(self.req_a)
        for method, url in (
            ("GET", reverse("requester:request_detail", kwargs={"request_id": self.sr_b.request_id})),
            ("POST", reverse("requester:task_confirm", kwargs={"request_id": self.sr_b.request_id})),
            ("POST", reverse("requester:task_deny", kwargs={"request_id": self.sr_b.request_id})),
        ):
            with self.subTest(idor="cross_requester", method=method, url=url):
                self._assert_forbidden_and_audited(self.req_a, method, url)

        # Cross-unit IDOR probes
        self._login(self.staff_a)
        for method, url in (
            ("GET", reverse("unit:task_convert", kwargs={"request_id": self.sr_b.request_id})),
            ("GET", reverse("unit:task_reschedule", kwargs={"task_id": self.task_b.task_id})),
            ("GET", reverse("crew:detail", kwargs={"crew_id": self.crew_b.crew_id})),
        ):
            with self.subTest(idor="cross_unit", method=method, url=url):
                self._assert_forbidden_and_audited(self.staff_a, method, url)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class PasscodeUpdateFR082TC217Tests(TestCase):
    """TC-217 / FR-082: Self-service passcode update across all 4 authenticated roles."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Engineering")
        self.old_pass = "OldPass#2026!"
        hashed = hash_passcode(self.old_pass)
        self.vpa = UserAccount.objects.create(
            login_id="PW-VPA",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hashed,
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.director = UserAccount.objects.create(
            login_id="PW-DIR",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.staff = UserAccount.objects.create(
            login_id="PW-SUP",
            given_name="Ramon",
            family_name="Cruz",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="PW Unit",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="PW form.",
            supervisor=self.staff,
        )
        self.staff.unit = self.unit
        self.staff.save(update_fields=["unit"])
        self.requester = UserAccount.objects.create(
            login_id="PW-REQ",
            given_name="Liza",
            family_name="Santos",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_anonymous_user_redirected_to_login(self) -> None:
        resp = self.client.get(reverse("core:passcode_change"), secure=True)
        self.assertEqual(resp.status_code, 302)
        self.assertIn(reverse("core:login"), resp["Location"])

    def test_all_four_roles_can_rotate_passcode_with_session_rotation_and_audit(self) -> None:
        for user in (self.vpa, self.director, self.staff, self.requester):
            with self.subTest(role=user.role):
                cache.clear()
                self.client.logout()
                self.assertEqual(
                    self.client.post(
                        reverse("core:login"),
                        data={"login_id": user.login_id, "passcode": self.old_pass},
                        secure=True,
                    ).status_code,
                    302,
                )
                old_hash = user.passcode_hash
                session_before = self.client.session.session_key
                new_pass = f"NewPass#{user.user_id}!"
                resp = self.client.post(
                    reverse("core:passcode_change"),
                    data={
                        "current_passcode": self.old_pass,
                        "new_passcode": new_pass,
                        "confirm_passcode": new_pass,
                    },
                    secure=True,
                )
                self.assertEqual(resp.status_code, 302)
                self.assertNotEqual(self.client.session.session_key, session_before)
                # User stays logged in after rotation
                self.assertEqual(self.client.get(reverse("core:passcode_change"), secure=True).status_code, 200)

                user.refresh_from_db()
                self.assertNotEqual(user.passcode_hash, old_hash)
                self.assertNotIn(new_pass, user.passcode_hash)
                self.assertTrue(
                    AuditLogEntry.objects.filter(
                        user=user,
                        action=AuditLogEntry.Action.STATUS_CHANGE,
                        new_value=f"Passcode rotated for {user.login_id}",
                    ).exists()
                )

                # Old passcode no longer works, new passcode works
                cache.clear()
                self.client.logout()
                self.assertEqual(
                    self.client.post(
                        reverse("core:login"),
                        data={"login_id": user.login_id, "passcode": self.old_pass},
                        secure=True,
                    ).status_code,
                    401,
                )
                cache.clear()
                self.assertEqual(
                    self.client.post(
                        reverse("core:login"),
                        data={"login_id": user.login_id, "passcode": new_pass},
                        secure=True,
                    ).status_code,
                    302,
                )

    def test_invalid_passcode_update_lists_every_unmet_rule_and_preserves_hash(self) -> None:
        self.client.post(
            reverse("core:login"),
            data={"login_id": self.requester.login_id, "passcode": self.old_pass},
            secure=True,
        )
        original_hash = self.requester.passcode_hash
        resp = self.client.post(
            reverse("core:passcode_change"),
            data={
                "current_passcode": "Wrong#Pass1",
                "new_passcode": "short",
                "confirm_passcode": "different",
            },
            secure=True,
        )
        self.assertEqual(resp.status_code, 400)
        html = resp.content.decode("utf-8")
        self.assertIn("Current passcode is incorrect.", html)
        self.assertIn("Must be at least 8 characters long.", html)
        self.assertIn("Must contain at least one digit.", html)
        self.assertIn("Must contain at least one symbol.", html)
        self.assertIn("New passcode and confirmation do not match.", html)
        self.requester.refresh_from_db()
        self.assertEqual(self.requester.passcode_hash, original_hash)

    def test_audit_write_failure_rolls_back_passcode_hash(self) -> None:
        self.client.post(
            reverse("core:login"),
            data={"login_id": self.requester.login_id, "passcode": self.old_pass},
            secure=True,
        )
        original_hash = self.requester.passcode_hash
        with patch("core.auth.record_audit_entry", side_effect=AuditWriteError("audit down")):
            resp = self.client.post(
                reverse("core:passcode_change"),
                data={
                    "current_passcode": self.old_pass,
                    "new_passcode": "ValidNew#2026!",
                    "confirm_passcode": "ValidNew#2026!",
                },
                secure=True,
            )
        self.assertEqual(resp.status_code, 500)
        self.requester.refresh_from_db()
        self.assertEqual(self.requester.passcode_hash, original_hash)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class UsabilityFormsNFR015TC225Tests(TestCase):
    """TC-225 / NFR-015: First-time form ergonomics, labels, inline help, defaults, ARIA error hooks, and preserved inputs."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")
        self.passcode = "Usability#2026!"
        hashed = hash_passcode(self.passcode)
        self.requester = UserAccount.objects.create(
            login_id="USE-REQ",
            given_name="Clara",
            family_name="Bautista",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.staff = UserAccount.objects.create(
            login_id="USE-SUP",
            given_name="Ramon",
            family_name="Cruz",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS standard form.",
            supervisor=self.staff,
        )
        self.staff.unit = self.unit
        self.staff.save(update_fields=["unit"])

    def tearDown(self) -> None:
        cache.clear()

    def test_requester_intake_form_defaults_labels_help_aria_errors_and_preserved_values(self) -> None:
        import time

        t0 = time.perf_counter()
        self.client.post(
            reverse("requester:login"),
            data={"login_id": self.requester.login_id, "passcode": self.passcode},
            secure=True,
        )
        get_resp = self.client.get(reverse("requester:request_create"), secure=True)
        self.assertEqual(get_resp.status_code, 200)
        html = get_resp.content.decode("utf-8")
        # Semantic labels + inline helper hints + pre-selected requester office default
        for field_id in ("id_office", "id_building", "id_room_number", "id_details", "id_photo"):
            self.assertIn(f'for="{field_id}"', html)
            self.assertIn(f'id="{field_id}_help"', html)
        self.assertIn(f'value="{self.office.office_id}" selected', html)

        # Validation error highlights invalid field with aria-invalid + aria-describedby while keeping valid inputs
        err_resp = self.client.post(
            reverse("requester:request_create"),
            data={
                "office": self.office.office_id,
                "building": self.building.building_id,
                "room_number": "Rm-208",
                "details": "Short",
            },
            secure=True,
        )
        self.assertEqual(err_resp.status_code, 400)
        err_html = err_resp.content.decode("utf-8")
        self.assertIn('aria-invalid="true"', err_html)
        self.assertIn('aria-describedby="id_details_error"', err_html)
        self.assertIn('id="id_details_error"', err_html)
        self.assertIn('value="Rm-208"', err_html)

        # First-time completion well within <= 120.0s (2.0 min) NFR-015 budget
        ok_resp = self.client.post(
            reverse("requester:request_create"),
            data={
                "office": self.office.office_id,
                "building": self.building.building_id,
                "room_number": "Rm-208",
                "details": "Broken fluorescent ballast buzzing loudly in room 208.",
            },
            secure=True,
        )
        elapsed = time.perf_counter() - t0
        self.assertEqual(ok_resp.status_code, 302)
        self.assertLessEqual(elapsed, 120.0)

    def test_unit_task_conversion_and_phone_forms_enforce_labels_help_aria_and_input_preservation(self) -> None:
        routed_sr = ServiceRequest.objects.create(
            request_number="SR-2026-02251",
            details="Leaking sink trap in engineering faculty washroom.",
            room_number="104",
            status=ServiceRequest.Status.ROUTED,
            triage_category=ServiceRequest.Category.PLUMBING_SANITARY,
            triage_priority=PriorityLevel.RED,
            requester=self.requester,
            office=self.office,
            building=self.building,
            unit=self.unit,
        )
        self.client.post(
            reverse("unit:login"),
            data={"login_id": self.staff.login_id, "passcode": self.passcode},
            secure=True,
        )
        get_conv = self.client.get(
            reverse("unit:task_convert", kwargs={"request_id": routed_sr.request_id}),
            secure=True,
        )
        self.assertEqual(get_conv.status_code, 200)
        conv_html = get_conv.content.decode("utf-8")
        for field_id in ("id_description", "id_priority_level", "id_planned_start", "id_planned_end"):
            self.assertIn(f'for="{field_id}"', conv_html)
            self.assertIn(f'id="{field_id}_help"', conv_html)
        # Logical default: pre-populated Red priority from Director triage
        self.assertIn('value="Red" selected', conv_html)

        # Validation error preserves valid description while linking planned_end error via aria-describedby
        bad_conv = self.client.post(
            reverse("unit:task_convert", kwargs={"request_id": routed_sr.request_id}),
            data={
                "description": "Replace P-trap assembly and test seal",
                "priority_level": PriorityLevel.RED,
                "planned_start": "2026-12-29T14:00",
                "planned_end": "2026-12-29T09:00",
            },
            secure=True,
        )
        self.assertEqual(bad_conv.status_code, 400)
        bad_html = bad_conv.content.decode("utf-8")
        self.assertIn("Replace P-trap assembly and test seal", bad_html)
        self.assertIn('aria-invalid="true"', bad_html)
        self.assertIn('aria-describedby="id_planned_end_error"', bad_html)
        self.assertIn('id="id_planned_end_error"', bad_html)
        self.assertIn("Planned end cannot be before planned start.", bad_html)
