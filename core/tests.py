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
