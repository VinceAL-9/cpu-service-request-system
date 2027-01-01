"""Unit tests for the Requester Portal (IF-012, SRS v3.1)."""

from datetime import datetime, timedelta
import io
import json
import struct
import time
from unittest.mock import patch
import zlib
from zoneinfo import ZoneInfo

from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import DatabaseError
from django.test import TestCase, override_settings
from django.urls import reverse

from core.approvals import list_pending_requester_registrations
from core.auth import ACCESS_DENIED_MESSAGE, hash_passcode
from core.models import (
    AuditLogEntry,
    Building,
    Notification,
    Office,
    PriorityLevel,
    RequestPhoto,
    ServiceRequest,
    Task,
    Unit,
    UserAccount,
)
from core.routing import list_director_triage_inbox
from core.storage import PhotoUploadError, upload_photo_to_cloudinary, validate_photo_upload

MANILA_TZ = ZoneInfo("Asia/Manila")


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RequesterBaselineTests(TestCase):
    """Verify Requester v3.1 baseline login and dashboard render cleanly."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Computer Studies")
        self.passcode = "Req#2026!Pass"
        self.requester = UserAccount.objects.create(
            login_id="REQ-001",
            given_name="Liza",
            family_name="Mendoza",
            passcode_hash=hash_passcode(self.passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_requester_login_and_dashboard_smoke(self) -> None:
        resp = self.client.post(
            reverse("requester:login"),
            data={"login_id": self.requester.login_id, "passcode": self.passcode},
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], reverse("requester:dashboard"))
        dash = self.client.get(reverse("requester:dashboard"), secure=True)
        self.assertEqual(dash.status_code, 200)
        self.assertIn("IF-012", dash.content.decode("utf-8"))


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RequesterRegistrationTC190Tests(TestCase):
    """TC-190 / FR-055: Requester self-registration with Employee ID, split names, dynamic passcode, and RA 10173 consent."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Engineering")

    def tearDown(self) -> None:
        cache.clear()

    def test_valid_registration_creates_pending_hashed_account_with_consent(self) -> None:
        raw_passcode = "Dean#2026!Ok"
        get_resp = self.client.get(reverse("requester:register"), secure=True)
        self.assertEqual(get_resp.status_code, 200)
        get_html = get_resp.content.decode("utf-8")
        self.assertIn("Employee ID", get_html)
        self.assertIn("Given name", get_html)
        self.assertIn("Family name", get_html)
        self.assertNotIn("Exactly 15 characters", get_html)

        resp = self.client.post(
            reverse("requester:register"),
            data={
                "login_id": "2026-00101",
                "given_name": "Clara",
                "family_name": "Bautista",
                "passcode": raw_passcode,
                "affiliation": "Faculty",
                "office": self.office.office_id,
                "privacy_consent": "on",
            },
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        acct = UserAccount.objects.get(login_id="2026-00101")
        self.assertEqual(acct.given_name, "Clara")
        self.assertEqual(acct.family_name, "Bautista")
        self.assertEqual(acct.account_status, UserAccount.AccountStatus.PENDING)
        self.assertIsNotNone(acct.privacy_consent_at)
        self.assertNotEqual(acct.passcode_hash, raw_passcode)
        self.assertNotIn(raw_passcode, acct.passcode_hash)

    def test_invalid_inputs_student_and_duplicate_employee_id_are_denied(self) -> None:
        # Non-compliant passcode + digits in name + unchecked consent -> 400 with aria-invalid
        bad = self.client.post(
            reverse("requester:register"),
            data={
                "login_id": "2026-00102",
                "given_name": "Ana 123",
                "family_name": "",
                "passcode": "short",
                "affiliation": "Faculty",
                "office": "",
                "privacy_consent": "",
            },
            secure=True,
        )
        self.assertEqual(bad.status_code, 400)
        html = bad.content.decode("utf-8")
        self.assertIn('aria-invalid="true"', html)
        self.assertIn('aria-describedby="passcode_error"', html)
        self.assertIn('aria-describedby="privacy_consent_error"', html)
        self.assertFalse(UserAccount.objects.filter(login_id="2026-00102").exists())

        # Student affiliation -> 403
        student = self.client.post(
            reverse("requester:register"),
            data={
                "login_id": "2026-00103",
                "given_name": "Ben",
                "family_name": "Lim",
                "passcode": "Valid#2026!",
                "affiliation": "Undergraduate Student",
                "office": self.office.office_id,
                "privacy_consent": "on",
            },
            secure=True,
        )
        self.assertEqual(student.status_code, 403)
        self.assertFalse(UserAccount.objects.filter(login_id="2026-00103").exists())

        # Duplicate Employee ID (case-insensitive) -> 409
        UserAccount.objects.create(
            login_id="2026-DUP",
            given_name="Maria",
            family_name="Reyes",
            passcode_hash=hash_passcode("Valid#2026!"),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        dup = self.client.post(
            reverse("requester:register"),
            data={
                "login_id": "2026-dup",
                "given_name": "Mario",
                "family_name": "Reyes",
                "passcode": "Valid#2026!",
                "affiliation": "Faculty",
                "office": self.office.office_id,
                "privacy_consent": "on",
            },
            secure=True,
        )
        self.assertEqual(dup.status_code, 409)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RequesterApprovalQueueTC191Tests(TestCase):
    """TC-191 / FR-056: Newly registered PENDING requester queued to shared IF-011 approval list."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Science")
        self.admin_pass = "Admin#2026!Q"
        hashed = hash_passcode(self.admin_pass)
        self.vpa = UserAccount.objects.create(
            login_id="QVPA-01",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hashed,
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.director = UserAccount.objects.create(
            login_id="QDIR-01",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_pending_requester_appears_in_both_vpa_and_director_queues(self) -> None:
        resp = self.client.post(
            reverse("requester:register"),
            data={
                "login_id": "QREQ-001",
                "given_name": "Liza",
                "family_name": "Cruz",
                "passcode": "Queue#2026!",
                "affiliation": "Department Head",
                "office": self.office.office_id,
                "privacy_consent": "on",
            },
            secure=True,
        )
        self.assertEqual(resp.status_code, 302)
        acct = UserAccount.objects.get(login_id="QREQ-001")
        self.assertTrue(list_pending_requester_registrations().filter(user_id=acct.user_id).exists())
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=acct,
                action=AuditLogEntry.Action.STATUS_CHANGE,
                new_value=UserAccount.AccountStatus.PENDING,
            ).exists()
        )

        # Visible to VPA
        self.client.post(
            reverse("core:login"),
            data={"login_id": self.vpa.login_id, "passcode": self.admin_pass},
            secure=True,
        )
        self.assertIn("QREQ-001", self.client.get(reverse("vpa:approvals"), secure=True).content.decode("utf-8"))

        # Visible to Unit Director
        self.client.logout()
        self.client.post(
            reverse("core:login"),
            data={"login_id": self.director.login_id, "passcode": self.admin_pass},
            secure=True,
        )
        self.assertIn("QREQ-001", self.client.get(reverse("director:approvals"), secure=True).content.decode("utf-8"))

    def test_queue_database_error_surfaces_exact_message_and_keeps_pending(self) -> None:
        with patch(
            "requester.services.enqueue_pending_requester_for_vpa_approval",
            side_effect=DatabaseError("queue fail"),
        ):
            resp = self.client.post(
                reverse("requester:register"),
                data={
                    "login_id": "QREQ-FAIL",
                    "given_name": "Noel",
                    "family_name": "Tan",
                    "passcode": "Queue#2026!",
                    "affiliation": "Faculty",
                    "office": self.office.office_id,
                    "privacy_consent": "on",
                },
                secure=True,
            )
        self.assertEqual(resp.status_code, 500)
        self.assertIn("Registration not submitted. Try again.", resp.content.decode("utf-8"))
        acct = UserAccount.objects.get(login_id="QREQ-FAIL")
        self.assertEqual(acct.account_status, UserAccount.AccountStatus.PENDING)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RequesterLoginTC192Tests(TestCase):
    """TC-192 / FR-057: Active requester login, session rotation, pending/rejected denial, and cooldown."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Law")
        self.passcode = "Req#192!Pass"
        hashed = hash_passcode(self.passcode)
        self.active = UserAccount.objects.create(
            login_id="LREQ-ACT",
            given_name="Rosa",
            family_name="Tan",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.pending = UserAccount.objects.create(
            login_id="LREQ-PND",
            given_name="Paul",
            family_name="Go",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.PENDING,
            is_active=True,
            office=self.office,
        )
        self.rejected = UserAccount.objects.create(
            login_id="LREQ-REJ",
            given_name="Mia",
            family_name="Lee",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.REJECTED,
            rejection_reason="Not employed",
            is_active=True,
            office=self.office,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_active_requester_logs_in_and_rotates_session_on_both_portals(self) -> None:
        for url_name in ("requester:login", "core:login"):
            with self.subTest(portal=url_name):
                self.client.logout()
                self.client.get(reverse(url_name), secure=True)
                before_key = self.client.session.session_key
                resp = self.client.post(
                    reverse(url_name),
                    data={"login_id": self.active.login_id, "passcode": self.passcode},
                    secure=True,
                )
                self.assertEqual(resp.status_code, 302)
                self.assertEqual(resp["Location"], reverse("requester:dashboard"))
                self.assertNotEqual(self.client.session.session_key, before_key)

    def test_pending_rejected_and_wrong_passcode_denied_audited_and_cooled_down(self) -> None:
        for account in (self.pending, self.rejected):
            with self.subTest(status=account.account_status):
                resp = self.client.post(
                    reverse("requester:login"),
                    data={"login_id": account.login_id, "passcode": self.passcode},
                    secure=True,
                )
                self.assertEqual(resp.status_code, 401)
                self.assertTrue(
                    AuditLogEntry.objects.filter(
                        user=account,
                        action=AuditLogEntry.Action.DENIED_ACCESS,
                    ).exists()
                )
                blocked = self.client.post(
                    reverse("requester:login"),
                    data={"login_id": account.login_id, "passcode": self.passcode},
                    secure=True,
                )
                self.assertEqual(blocked.status_code, 429)

        # Wrong passcode triggers 401 + cooldown
        wrong = self.client.post(
            reverse("requester:login"),
            data={"login_id": self.active.login_id, "passcode": "Wrong#Pass1"},
            secure=True,
        )
        self.assertEqual(wrong.status_code, 401)
        self.assertEqual(wrong.get("Retry-After"), "5")
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.active,
                action=AuditLogEntry.Action.DENIED_ACCESS,
            ).exists()
        )
        self.assertEqual(
            self.client.post(
                reverse("requester:login"),
                data={"login_id": self.active.login_id, "passcode": self.passcode},
                secure=True,
            ).status_code,
            429,
        )


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class ServiceRequestSubmissionTC193Tests(TestCase):
    """TC-193 / FR-058: Standardized web service request submission without direct unit selection."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Building")
        self.passcode = "Req#193!Pass"
        self.requester = UserAccount.objects.create(
            login_id="REQ-193",
            given_name="Clara",
            family_name="Bautista",
            passcode_hash=hash_passcode(self.passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.client.post(
            reverse("requester:login"),
            data={"login_id": self.requester.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_form_has_no_unit_selector_and_accepts_submission_with_optional_hints_omitted_or_set(self) -> None:
        get_resp = self.client.get(reverse("requester:request_create"), secure=True)
        self.assertEqual(get_resp.status_code, 200)
        html = get_resp.content.decode("utf-8")
        self.assertNotIn('name="unit"', html)
        self.assertNotIn("job-type-routes", html)

        # Submit WITHOUT optional job_type / work_category hints
        resp1 = self.client.post(
            reverse("requester:request_create"),
            data={
                "office": self.office.office_id,
                "building": self.building.building_id,
                "room_number": "204",
                "details": "Flickering fluorescent tube in lecture room 204.",
                "job_type": "",
                "work_category": "",
                "other_category_text": "",
            },
            secure=True,
        )
        self.assertEqual(resp1.status_code, 302)
        sr1 = ServiceRequest.objects.get(room_number="204")
        self.assertIsNone(sr1.unit)
        self.assertEqual(sr1.job_type, "")
        self.assertEqual(sr1.work_category, "")
        self.assertEqual(sr1.status, ServiceRequest.Status.SUBMITTED)

        # Submit WITH work_category == Others and custom text
        resp2 = self.client.post(
            reverse("requester:request_create"),
            data={
                "office": self.office.office_id,
                "building": self.building.building_id,
                "room_number": "Lab 3",
                "details": "Cracked glass pane on laboratory sliding window.",
                "job_type": ServiceRequest.JobType.CARPENTRY,
                "work_category": ServiceRequest.WorkCategory.OTHERS,
                "other_category_text": "Glass replacement",
            },
            secure=True,
        )
        self.assertEqual(resp2.status_code, 302)
        sr2 = ServiceRequest.objects.get(room_number="Lab 3")
        self.assertEqual(sr2.other_category_text, "Glass replacement")

        # Verify UTC+08:00 timestamp renders on detail page
        detail_html = self.client.get(
            reverse("requester:request_detail", kwargs={"request_id": sr1.request_id}),
            secure=True,
        ).content.decode("utf-8")
        self.assertIn("(UTC+08:00)", detail_html)

    def test_missing_required_fields_short_details_or_missing_others_text_rejected_with_aria(self) -> None:
        resp = self.client.post(
            reverse("requester:request_create"),
            data={
                "office": "",
                "building": "",
                "room_number": "",
                "details": "Too short",
                "work_category": ServiceRequest.WorkCategory.OTHERS,
                "other_category_text": "",
            },
            secure=True,
        )
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(ServiceRequest.objects.count(), 0)
        html = resp.content.decode("utf-8")
        self.assertIn('aria-invalid="true"', html)
        self.assertIn('id="id_details_error"', html)
        self.assertIn('id="id_other_category_text_error"', html)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class ServiceRequestTriageQueueTC194Tests(TestCase):
    """TC-194 / FR-059: Sequential SR-YYYY-NNNNN tracking ID, Director triage queue entry, and admin alert fallback."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Science")
        self.building = Building.objects.create(name="Science Hall")
        self.passcode = "Req#194!Pass"
        hashed = hash_passcode(self.passcode)
        self.vpa = UserAccount.objects.create(
            login_id="VPA-194",
            given_name="Elena",
            family_name="Mendoza",
            passcode_hash=hashed,
            role=UserAccount.Role.VPA,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.director = UserAccount.objects.create(
            login_id="DIR-194",
            given_name="Marco",
            family_name="Reyes",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_DIRECTOR,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.sup = UserAccount.objects.create(
            login_id="SUP-194",
            given_name="Ramon",
            family_name="Cruz",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        # Registered FMS unit MUST NOT receive auto-routed requests before Director triage
        self.fms_unit = Unit.objects.create(
            name="Facilities Maintenance and Services",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS standard form.",
            supervisor=self.sup,
        )
        self.requester = UserAccount.objects.create(
            login_id="REQ-194",
            given_name="Liza",
            family_name="Santos",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.client.post(
            reverse("requester:login"),
            data={"login_id": self.requester.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_sequential_sr_numbers_enter_director_triage_queue_without_auto_routing(self) -> None:
        for idx in (1, 2):
            resp = self.client.post(
                reverse("requester:request_create"),
                data={
                    "office": self.office.office_id,
                    "building": self.building.building_id,
                    "room_number": f"10{idx}",
                    "details": f"Water pipe leak under laboratory sink #{idx}.",
                    "job_type": ServiceRequest.JobType.PLUMBING,
                    "work_category": ServiceRequest.WorkCategory.REPAIR,
                },
                secure=True,
            )
            self.assertEqual(resp.status_code, 302)

        inbox = list(list_director_triage_inbox())
        self.assertEqual(len(inbox), 2)
        self.assertTrue(inbox[0].request_number.endswith("-00001"))
        self.assertTrue(inbox[1].request_number.endswith("-00002"))
        for sr in inbox:
            self.assertEqual(sr.status, ServiceRequest.Status.SUBMITTED)
            self.assertIsNone(sr.unit_id)
            self.assertTrue(
                AuditLogEntry.objects.filter(
                    request=sr,
                    action=AuditLogEntry.Action.STATUS_CHANGE,
                    new_value=ServiceRequest.Status.SUBMITTED,
                ).exists()
            )

    def test_triage_queue_error_holds_request_and_alerts_vpa_and_director(self) -> None:
        with patch(
            "core.routing.list_director_triage_inbox",
            side_effect=DatabaseError("triage inbox unavailable"),
        ):
            resp = self.client.post(
                reverse("requester:request_create"),
                data={
                    "office": self.office.office_id,
                    "building": self.building.building_id,
                    "room_number": "305",
                    "details": "Main breaker tripping repeatedly in room 305.",
                },
                secure=True,
            )
        self.assertEqual(resp.status_code, 302)
        sr = ServiceRequest.objects.get(room_number="305")
        self.assertEqual(sr.status, ServiceRequest.Status.SUBMITTED)
        self.assertIsNone(sr.unit_id)
        self.assertTrue(Notification.objects.filter(user=self.vpa, request=sr).exists())
        self.assertTrue(Notification.objects.filter(user=self.director, request=sr).exists())


def _build_valid_png_bytes(*, target_size_bytes: int = 256) -> bytes:
    """Build a minimal spec-valid 1x1 RGB PNG padded via a valid tEXt chunk to target_size_bytes."""

    def chunk(ctype: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(ctype + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + ctype + payload + struct.pack(">I", crc)

    sig = b"\x89PNG\r\n\x1a\n"
    ihdr = chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    idat = chunk(b"IDAT", zlib.compress(b"\x00\xff\x00\x00"))
    iend = chunk(b"IEND", b"")
    base_len = len(sig) + len(ihdr) + len(idat) + len(iend)
    extra = b""
    if target_size_bytes > base_len + 16:
        pad_len = target_size_bytes - base_len - 12
        extra = chunk(b"tEXt", b"note\x00" + (b"A" * max(0, pad_len - 5)))
    return sig + ihdr + extra + idat + iend


def _build_valid_jpeg_bytes(*, target_size_bytes: int = 256) -> bytes:
    """Build a spec-valid baseline 1x1 JPEG padded in entropy scan to target_size_bytes."""
    soi = b"\xff\xd8"
    app0 = b"\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    sof0 = b"\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00"
    sos_hdr = b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00"
    eoi = b"\xff\xd9"
    overhead = len(soi) + len(app0) + len(sof0) + len(sos_hdr) + len(eoi)
    scan_len = max(4, target_size_bytes - overhead)
    return soi + app0 + sof0 + sos_hdr + (b"\x7f" * scan_len) + eoi


@override_settings(
    SESSION_COOKIE_SECURE=True,
    CSRF_COOKIE_SECURE=True,
    CLOUDINARY_URL="cloudinary://123456:secretkey@cpu-test-cloud",
)
class ServiceRequestPhotoUploadTC016Tests(TestCase):
    """TC-016 / FR-016: Optional JPG/PNG photo validation, Cloudinary upload, RequestPhoto persistence, and error recovery."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Roblee Science Hall")
        self.passcode = "Req#016!Pass"
        self.requester = UserAccount.objects.create(
            login_id="REQ-016",
            given_name="Clara",
            family_name="Bautista",
            passcode_hash=hash_passcode(self.passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.client.post(
            reverse("requester:login"),
            data={"login_id": self.requester.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_valid_png_and_jpg_uploads_persist_request_photo_and_render_on_detail(self) -> None:
        cases = [
            ("pipe_leak.png", "image/png", _build_valid_png_bytes(target_size_bytes=4096), RequestPhoto.FileType.PNG),
            ("door_crack.jpg", "image/jpeg", _build_valid_jpeg_bytes(target_size_bytes=8192), RequestPhoto.FileType.JPG),
        ]
        for idx, (fname, ctype, raw_bytes, expected_type) in enumerate(cases, start=1):
            with self.subTest(filename=fname):
                cloud_url = f"https://res.cloudinary.com/cpu-test-cloud/image/upload/v1/{fname}"
                upload_file = SimpleUploadedFile(fname, raw_bytes, content_type=ctype)
                with patch("requester.services.upload_photo_to_cloudinary", return_value=cloud_url) as up_mock:
                    resp = self.client.post(
                        reverse("requester:request_create"),
                        data={
                            "office": self.office.office_id,
                            "building": self.building.building_id,
                            "room_number": f"20{idx}",
                            "details": f"Water seepage on ceiling tile in room 20{idx}.",
                            "photo": upload_file,
                        },
                        secure=True,
                    )
                self.assertEqual(resp.status_code, 302)
                up_mock.assert_called_once()
                sr = ServiceRequest.objects.get(room_number=f"20{idx}")
                photo = RequestPhoto.objects.get(request=sr)
                self.assertEqual(photo.file_type, expected_type)
                self.assertGreaterEqual(photo.file_size_kb, 1)
                self.assertLessEqual(photo.file_size_kb, 5120)
                self.assertEqual(photo.image_url, cloud_url)

                detail_html = self.client.get(
                    reverse("requester:request_detail", kwargs={"request_id": sr.request_id}),
                    secure=True,
                ).content.decode("utf-8")
                self.assertIn(cloud_url, detail_html)
                self.assertIn(expected_type, detail_html)

    def test_spoofed_unsupported_and_oversized_files_rejected_before_cloudinary_and_preserve_form(self) -> None:
        bad_files = [
            SimpleUploadedFile("report.pdf", b"%PDF-1.7 fake pdf content", content_type="application/pdf"),
            SimpleUploadedFile("spoofed.jpg", b"%PDF-1.7 disguised as jpg", content_type="image/jpeg"),
            SimpleUploadedFile("anim.gif", b"GIF89a\x01\x00\x01\x00\x00\xff\x00;", content_type="image/gif"),
            SimpleUploadedFile("vector.svg", b"<svg xmlns='http://www.w3.org/2000/svg'></svg>", content_type="image/svg+xml"),
            SimpleUploadedFile(
                "too_big.jpg",
                _build_valid_jpeg_bytes(target_size_bytes=(5120 * 1024) + 1024),
                content_type="image/jpeg",
            ),
        ]
        for bad_file in bad_files:
            with self.subTest(filename=bad_file.name):
                with patch("requester.services.upload_photo_to_cloudinary") as up_mock:
                    resp = self.client.post(
                        reverse("requester:request_create"),
                        data={
                            "office": self.office.office_id,
                            "building": self.building.building_id,
                            "room_number": "404",
                            "details": "Preserved details text when photo is rejected.",
                            "photo": bad_file,
                        },
                        secure=True,
                    )
                self.assertEqual(resp.status_code, 400)
                up_mock.assert_not_called()
                self.assertEqual(ServiceRequest.objects.count(), 0)
                self.assertEqual(RequestPhoto.objects.count(), 0)
                html = resp.content.decode("utf-8")
                self.assertIn("Preserved details text when photo is rejected.", html)
                self.assertIn('id="id_photo_error"', html)

    def test_failed_cloudinary_upload_does_not_create_orphan_request_and_preserves_form_state(self) -> None:
        valid_png = SimpleUploadedFile(
            "ceiling.png",
            _build_valid_png_bytes(target_size_bytes=2048),
            content_type="image/png",
        )
        with patch(
            "requester.services.upload_photo_to_cloudinary",
            side_effect=PhotoUploadError("upload_failed", "Photo could not be uploaded. Please try again."),
        ):
            resp = self.client.post(
                reverse("requester:request_create"),
                data={
                    "office": self.office.office_id,
                    "building": self.building.building_id,
                    "room_number": "501",
                    "details": "Broken exhaust fan inside chemistry prep room 501.",
                    "photo": valid_png,
                },
                secure=True,
            )
        self.assertEqual(resp.status_code, 502)
        self.assertEqual(ServiceRequest.objects.count(), 0)
        self.assertEqual(RequestPhoto.objects.count(), 0)
        html = resp.content.decode("utf-8")
        self.assertIn("Photo could not be uploaded. Please try again.", html)
        self.assertIn("Broken exhaust fan inside chemistry prep room 501.", html)

    def test_upload_photo_to_cloudinary_signs_request_and_extracts_secure_url(self) -> None:
        validated = validate_photo_upload(
            SimpleUploadedFile("valve.png", _build_valid_png_bytes(target_size_bytes=512), content_type="image/png")
        )

        class _FakeResp(io.BytesIO):
            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *args: object) -> None:
                self.close()

        expected_url = "https://res.cloudinary.com/cpu-test-cloud/image/upload/v1/service_requests/valve.png"
        fake_payload = json.dumps({"secure_url": expected_url}).encode("utf-8")
        with patch("core.storage.urllib.request.urlopen", return_value=_FakeResp(fake_payload)) as open_mock:
            returned_url = upload_photo_to_cloudinary(validated)
        self.assertEqual(returned_url, expected_url)
        sent_req = open_mock.call_args.args[0]
        self.assertEqual(sent_req.full_url, "https://api.cloudinary.com/v1_1/cpu-test-cloud/image/upload")
        self.assertIn(b'name="signature"', sent_req.data)


@override_settings(
    SESSION_COOKIE_SECURE=True,
    CSRF_COOKIE_SECURE=True,
    CLOUDINARY_URL="cloudinary://123456:secretkey@cpu-test-cloud",
)
class PhotoUploadPerformanceNFR003TC046Tests(TestCase):
    """TC-046 / NFR-003: 5 MB JPG/PNG upload completes <= 5.0s and > 5 MB rejection fails < 0.5s without upload."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Science")
        self.building = Building.objects.create(name="Uy Building")
        self.passcode = "Req#046!Pass"
        self.requester = UserAccount.objects.create(
            login_id="REQ-046",
            given_name="Liza",
            family_name="Mendoza",
            passcode_hash=hash_passcode(self.passcode),
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.client.post(
            reverse("requester:login"),
            data={"login_id": self.requester.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_five_megabyte_photo_upload_completes_within_five_seconds_and_oversized_fails_under_half_second(self) -> None:
        five_mb_jpeg = _build_valid_jpeg_bytes(target_size_bytes=5120 * 1024)
        self.assertEqual(len(five_mb_jpeg), 5120 * 1024)

        upload_5mb = SimpleUploadedFile("five_mb_issue.jpg", five_mb_jpeg, content_type="image/jpeg")
        cloud_url = "https://res.cloudinary.com/cpu-test-cloud/image/upload/v1/five_mb_issue.jpg"
        t0 = time.perf_counter()
        with patch("requester.services.upload_photo_to_cloudinary", return_value=cloud_url) as up_mock:
            resp_ok = self.client.post(
                reverse("requester:request_create"),
                data={
                    "office": self.office.office_id,
                    "building": self.building.building_id,
                    "room_number": "101",
                    "details": "5 MB high-resolution photo of cracked concrete beam.",
                    "photo": upload_5mb,
                },
                secure=True,
            )
        elapsed_ok = time.perf_counter() - t0
        self.assertEqual(resp_ok.status_code, 302)
        up_mock.assert_called_once()
        self.assertLessEqual(elapsed_ok, 5.0, f"5 MB upload took {elapsed_ok:.3f}s (> 5.0s NFR-003 limit)")
        photo_row = RequestPhoto.objects.get()
        self.assertEqual(photo_row.file_size_kb, 5120)

        # Oversized (> 5 MB) rejected immediately (< 0.5s) before Cloudinary call
        oversized_bytes = five_mb_jpeg + b"\x00" * 4096
        oversized_file = SimpleUploadedFile("oversized.jpg", oversized_bytes, content_type="image/jpeg")
        t1 = time.perf_counter()
        with patch("requester.services.upload_photo_to_cloudinary") as up_blocked:
            resp_bad = self.client.post(
                reverse("requester:request_create"),
                data={
                    "office": self.office.office_id,
                    "building": self.building.building_id,
                    "room_number": "102",
                    "details": "Oversized attachment should be rejected immediately.",
                    "photo": oversized_file,
                },
                secure=True,
            )
        elapsed_bad = time.perf_counter() - t1
        self.assertEqual(resp_bad.status_code, 400)
        up_blocked.assert_not_called()
        self.assertLess(elapsed_bad, 0.5, f"Oversized file rejection took {elapsed_bad:.3f}s (>= 0.5s limit)")


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RequesterDashboardTC014Tests(TestCase):
    """TC-014 / FR-014: Requester dashboard paginated list, 5 v3.1 statuses, HTMX filter parity, and empty state."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Computer Studies")
        self.building = Building.objects.create(name="MT Building")
        self.passcode = "Req#014!Pass"
        hashed = hash_passcode(self.passcode)
        self.requester = UserAccount.objects.create(
            login_id="REQ-014",
            given_name="Liza",
            family_name="Mendoza",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.empty_requester = UserAccount.objects.create(
            login_id="REQ-EMPTY",
            given_name="Noel",
            family_name="Tan",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_empty_dashboard_renders_clean_empty_state_and_navigation(self) -> None:
        self.client.post(
            reverse("requester:login"),
            data={"login_id": self.empty_requester.login_id, "passcode": self.passcode},
            secure=True,
        )
        resp = self.client.get(reverse("requester:dashboard"), secure=True)
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode("utf-8")
        self.assertIn('data-interface="IF-012"', html)
        self.assertIn("No service requests yet", html)
        self.assertIn(reverse("requester:request_create"), html)

    def test_dashboard_orders_newest_first_displays_v31_statuses_task_status_htmx_filter_and_pagination(self) -> None:
        base_dt = datetime(2026, 12, 20, 9, 0, tzinfo=MANILA_TZ)
        statuses = [
            ServiceRequest.Status.SUBMITTED,
            ServiceRequest.Status.ROUTED,
            ServiceRequest.Status.FOR_APPROVAL,
            ServiceRequest.Status.PROCESSED,
            ServiceRequest.Status.DECLINED,
        ]
        created: list[ServiceRequest] = []
        for idx, st in enumerate(statuses, start=1):
            sr = ServiceRequest.objects.create(
                request_number=f"SR-2026-0140{idx}",
                details=f"Request #{idx} detail text for status {st}.",
                room_number=f"30{idx}",
                status=st,
                submitted_at=base_dt + timedelta(hours=idx),
                requester=self.requester,
                office=self.office,
                building=self.building,
            )
            created.append(sr)

        # Attach an In Progress Task to the Processed request
        Task.objects.create(
            description="Repair network conduit",
            priority_level=PriorityLevel.ORANGE,
            planned_start=base_dt + timedelta(days=1),
            planned_end=base_dt + timedelta(days=2),
            status=Task.Status.IN_PROGRESS,
            request=created[3],
        )

        self.client.post(
            reverse("requester:login"),
            data={"login_id": self.requester.login_id, "passcode": self.passcode},
            secure=True,
        )
        full = self.client.get(reverse("requester:dashboard"), secure=True)
        self.assertEqual(full.status_code, 200)
        html = full.content.decode("utf-8")
        # All 5 v3.1 statuses rendered as filter tabs + UTC+08:00 timestamp + Task status
        for st in statuses:
            self.assertIn(st, html)
        self.assertIn("In Progress", html)
        self.assertIn("(UTC+08:00)", html)
        # Newest-first ordering: SR-2026-01405 appears before SR-2026-01401
        self.assertLess(html.index("SR-2026-01405"), html.index("SR-2026-01401"))

        # HTMX status filter parity vs full-page status filter
        htmx_routed = self.client.get(
            reverse("requester:dashboard") + "?status=Routed",
            headers={"HX-Request": "true"},
            secure=True,
        )
        full_routed = self.client.get(reverse("requester:dashboard") + "?status=Routed", secure=True)
        self.assertEqual(htmx_routed.status_code, 200)
        self.assertEqual(full_routed.status_code, 200)
        htmx_body = htmx_routed.content.decode("utf-8")
        self.assertNotIn("<!DOCTYPE html>", htmx_body)
        self.assertIn("SR-2026-01402", htmx_body)
        self.assertNotIn("SR-2026-01401", htmx_body)
        self.assertIn("SR-2026-01402", full_routed.content.decode("utf-8"))

        # Pagination parity (page_size=2 -> 3 pages)
        page2 = self.client.get(
            reverse("requester:dashboard") + "?page=2&page_size=2",
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(page2.status_code, 200)
        p2_html = page2.content.decode("utf-8")
        self.assertIn("Page 2 of 3 (5 total)", p2_html)
        self.assertIn("SR-2026-01403", p2_html)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RequesterPrivacyIsolationTC018Tests(TestCase):
    """TC-018 / FR-018: Zero cross-requester visibility on dashboard and 403 + Denied access audit on IDOR probes."""

    def setUp(self) -> None:
        cache.clear()
        self.office = Office.objects.create(name="College of Arts")
        self.building = Building.objects.create(name="Arts Hall")
        self.passcode = "Req#018!Pass"
        hashed = hash_passcode(self.passcode)
        self.req_a = UserAccount.objects.create(
            login_id="REQ-018A",
            given_name="Ana",
            family_name="Lim",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.req_b = UserAccount.objects.create(
            login_id="REQ-018B",
            given_name="Bea",
            family_name="Cruz",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.sr_a = ServiceRequest.objects.create(
            request_number="SR-2026-01801",
            details="Requester A private office door lock.",
            room_number="101",
            requester=self.req_a,
            office=self.office,
            building=self.building,
        )
        self.sr_b = ServiceRequest.objects.create(
            request_number="SR-2026-01802",
            details="CONFIDENTIAL Requester B cabinet repair.",
            room_number="202",
            status=ServiceRequest.Status.PROCESSED,
            requester=self.req_b,
            office=self.office,
            building=self.building,
        )
        Task.objects.create(
            description="Fix Requester B cabinet hinge",
            priority_level=PriorityLevel.YELLOW,
            planned_start=datetime(2026, 12, 21, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 12, 22, 17, 0, tzinfo=MANILA_TZ),
            status=Task.Status.FINISHED,
            actual_start=datetime(2026, 12, 21, 9, 0, tzinfo=MANILA_TZ),
            actual_finish=datetime(2026, 12, 21, 15, 0, tzinfo=MANILA_TZ),
            request=self.sr_b,
        )
        self.client.post(
            reverse("requester:login"),
            data={"login_id": self.req_a.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_requester_a_never_sees_requester_b_requests_in_queryset_or_html(self) -> None:
        from requester.services import list_requester_service_requests

        page = list_requester_service_requests(self.req_a)
        self.assertEqual([r.request_number for r in page.requests], ["SR-2026-01801"])

        dash_html = self.client.get(reverse("requester:dashboard"), secure=True).content.decode("utf-8")
        self.assertIn("SR-2026-01801", dash_html)
        self.assertNotIn("SR-2026-01802", dash_html)
        self.assertNotIn("CONFIDENTIAL Requester B", dash_html)

    def test_direct_detail_confirm_and_deny_idor_probes_return_403_and_audit(self) -> None:
        probes = [
            ("GET", reverse("requester:request_detail", kwargs={"request_id": self.sr_b.request_id}), {}),
            (
                "POST",
                reverse("requester:task_confirm", kwargs={"request_id": self.sr_b.request_id}),
                {"satisfaction_rating": "5", "feedback": "Spoofed"},
            ),
            (
                "POST",
                reverse("requester:task_deny", kwargs={"request_id": self.sr_b.request_id}),
                {"denial_reason": "Spoofed denial"},
            ),
        ]
        for method, url, payload in probes:
            with self.subTest(method=method, url=url):
                before = AuditLogEntry.objects.filter(
                    user=self.req_a,
                    action=AuditLogEntry.Action.DENIED_ACCESS,
                ).count()
                resp = (
                    self.client.post(url, data=payload, secure=True)
                    if method == "POST"
                    else self.client.get(url, secure=True)
                )
                self.assertEqual(resp.status_code, 403)
                self.assertEqual(resp.content.decode("utf-8"), ACCESS_DENIED_MESSAGE)
                after = AuditLogEntry.objects.filter(
                    user=self.req_a,
                    action=AuditLogEntry.Action.DENIED_ACCESS,
                ).count()
                self.assertEqual(after, before + 1)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RequesterTaskFinishedNotificationTC019Tests(TestCase):
    """TC-019 / FR-019: Notify requester on task finish with UTC+08:00 timestamp, <=200 chars, and 3x 1-minute retries."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Req#019!Pass"
        hashed = hash_passcode(self.passcode)
        self.office = Office.objects.create(name="College of Engineering")
        self.building = Building.objects.create(name="Engineering Hall")
        self.requester = UserAccount.objects.create(
            login_id="REQ-019",
            given_name="Maria",
            family_name="Santos",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.supervisor = UserAccount.objects.create(
            login_id="SUP-019",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS Notification Unit 019",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.supervisor,
        )
        self.supervisor.unit = self.unit
        self.supervisor.save(update_fields=["unit"])

        self.sr = ServiceRequest.objects.create(
            request_number="SR-2026-01901",
            source=ServiceRequest.Source.WEB,
            room_number="204",
            details="Repair leaking overhead chilled-water pipe in lab 204.",
            status=ServiceRequest.Status.PROCESSED,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Replace insulated copper elbow and pressure-test line.",
            priority_level=PriorityLevel.RED,
            planned_start=datetime(2026, 5, 11, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 11, 17, 0, tzinfo=MANILA_TZ),
            actual_start=datetime(2026, 5, 11, 9, 0, tzinfo=MANILA_TZ),
            actual_finish=datetime(2026, 5, 11, 14, 30, tzinfo=MANILA_TZ),
            status=Task.Status.FINISHED,
            request=self.sr,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_immediate_delivery_renders_utc8_on_requester_dashboard(self) -> None:
        from core.notifications import notify_requester_task_finished

        sleeps: list[float] = []
        result = notify_requester_task_finished(
            task=self.task,
            actor=self.supervisor,
            sleep_fn=sleeps.append,
        )
        self.assertTrue(result.delivered)
        self.assertEqual(result.attempts, 1)
        self.assertEqual(result.retries, 0)
        self.assertEqual(sleeps, [])
        assert result.notification is not None
        self.assertLessEqual(len(result.notification.message), 200)
        self.assertIn("SR-2026-01901", result.notification.message)
        self.assertIn("2026-05-11 14:30 (UTC+08:00)", result.notification.message)
        self.assertIn("Please confirm completion and rate service.", result.notification.message)

        self.client.post(
            reverse("requester:login"),
            data={"login_id": self.requester.login_id, "passcode": self.passcode},
            secure=True,
        )
        dash_html = self.client.get(reverse("requester:dashboard"), secure=True).content.decode("utf-8")
        self.assertIn("SR-2026-01901", dash_html)
        self.assertIn("Please confirm completion and rate service.", dash_html)

    def test_transient_failures_retry_at_60s_and_permanent_exhaustion_audits_without_reverting_finished(self) -> None:
        from core.notifications import notify_requester_task_finished

        # 1) Succeeds on 3rd attempt (after 2 retries of 60s each)
        real_create = Notification.objects.create
        calls = {"n": 0}

        def flaky_create(**kwargs):
            calls["n"] += 1
            if calls["n"] <= 2:
                raise DatabaseError("transient db blip")
            return real_create(**kwargs)

        sleeps_transient: list[float] = []
        with patch("core.notifications.Notification.objects.create", side_effect=flaky_create):
            res_ok = notify_requester_task_finished(
                task=self.task,
                actor=self.supervisor,
                sleep_fn=sleeps_transient.append,
            )
        self.assertTrue(res_ok.delivered)
        self.assertEqual(res_ok.attempts, 3)
        self.assertEqual(res_ok.retries, 2)
        self.assertEqual(sleeps_transient, [60, 60])

        # 2) Permanent failure exhausts 3 retries (4 attempts, three 60s intervals), logs audit, keeps Task Finished
        sleeps_exhausted: list[float] = []
        with patch("core.notifications.Notification.objects.create", side_effect=DatabaseError("notif table down")):
            res_fail = notify_requester_task_finished(
                task=self.task,
                actor=self.supervisor,
                sleep_fn=sleeps_exhausted.append,
            )
        self.assertFalse(res_fail.delivered)
        self.assertEqual(res_fail.attempts, 4)
        self.assertEqual(res_fail.retries, 3)
        self.assertEqual(sleeps_exhausted, [60, 60, 60])
        self.assertIsNotNone(res_fail.audit_log_entry)
        self.task.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.FINISHED)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RequesterTaskDenialTC021Tests(TestCase):
    """TC-021 / FR-021: Requester denies Finished task with mandatory reason, returning 1:1 task to Pending and notifying supervisor."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Req#021!Pass"
        hashed = hash_passcode(self.passcode)
        self.office = Office.objects.create(name="College of Nursing")
        self.building = Building.objects.create(name="Loreto D. Tupaz Building")
        self.requester = UserAccount.objects.create(
            login_id="REQ-021",
            given_name="Liza",
            family_name="Gomez",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.supervisor = UserAccount.objects.create(
            login_id="SUP-021",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS Denial Unit 021",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.supervisor,
        )
        self.supervisor.unit = self.unit
        self.supervisor.save(update_fields=["unit"])

        self.sr = ServiceRequest.objects.create(
            request_number="SR-2026-02101",
            source=ServiceRequest.Source.WEB,
            room_number="105",
            details="Sink faucet still dripping after washer replacement.",
            status=ServiceRequest.Status.PROCESSED,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Replace sink faucet cartridge.",
            priority_level=PriorityLevel.ORANGE,
            planned_start=datetime(2026, 5, 11, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 11, 12, 0, tzinfo=MANILA_TZ),
            actual_start=datetime(2026, 5, 11, 8, 30, tzinfo=MANILA_TZ),
            actual_finish=datetime(2026, 5, 11, 10, 30, tzinfo=MANILA_TZ),
            status=Task.Status.FINISHED,
            request=self.sr,
        )
        self.client.post(
            reverse("requester:login"),
            data={"login_id": self.requester.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_empty_reason_rejected_400_valid_denial_resets_same_task_to_pending_notifies_supervisor_and_rolls_back_on_error(self) -> None:
        url = reverse("requester:task_deny", kwargs={"request_id": self.sr.request_id})
        orig_task_id = self.task.task_id

        for bad_reason in ("", "   ", "d" * 501):
            with self.subTest(reason_len=len(bad_reason)):
                bad = self.client.post(
                    url,
                    data={"denial_reason": bad_reason},
                    headers={"HX-Request": "true"},
                    secure=True,
                )
                self.assertEqual(bad.status_code, 400)
                self.task.refresh_from_db()
                self.assertEqual(self.task.status, Task.Status.FINISHED)
                self.assertEqual(Notification.objects.count(), 0)

        # Simulated AuditLogEntry failure rolls back denial completely
        with patch("requester.services.AuditLogEntry.objects.create", side_effect=DatabaseError("audit down")):
            fail = self.client.post(
                url,
                data={"denial_reason": "Still leaking under pressure."},
                headers={"HX-Request": "true"},
                secure=True,
            )
        self.assertEqual(fail.status_code, 500)
        self.task.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.FINISHED)
        self.assertEqual(Notification.objects.count(), 0)

        # Valid denial resets the exact same 1:1 Task to Pending, saves denial_reason, audits, and notifies supervisor
        reason = "Cold water tap still drips steadily; valve seat needs resurfacing."
        ok = self.client.post(
            url,
            data={"denial_reason": reason},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(ok.status_code, 200)
        self.task.refresh_from_db()
        self.assertEqual(self.task.task_id, orig_task_id)
        self.assertEqual(self.task.status, Task.Status.PENDING)
        self.assertEqual(self.task.denial_reason, reason)
        self.assertEqual(Task.objects.filter(request=self.sr).count(), 1)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.requester,
                request=self.sr,
                action=AuditLogEntry.Action.STATUS_CHANGE,
                old_value=Task.Status.FINISHED,
                new_value=Task.Status.PENDING,
            ).exists()
        )
        self.assertTrue(
            Notification.objects.filter(user=self.supervisor, request=self.sr).exists()
        )

        # Denying an already-Pending task returns 409
        again = self.client.post(url, data={"denial_reason": "Second denial"}, secure=True)
        self.assertEqual(again.status_code, 409)


@override_settings(SESSION_COOKIE_SECURE=True, CSRF_COOKIE_SECURE=True)
class RequesterStarRatingConfirmFR083TC218Tests(TestCase):
    """TC-218 / FR-083: Mandatory 1-5 integer star rating confirmation with NO default (retiring Fair default)."""

    def setUp(self) -> None:
        cache.clear()
        self.passcode = "Req#218!Pass"
        hashed = hash_passcode(self.passcode)
        self.office = Office.objects.create(name="University Library")
        self.building = Building.objects.create(name="Henry Luce III Library")
        self.requester = UserAccount.objects.create(
            login_id="REQ-218",
            given_name="Elena",
            family_name="Villar",
            passcode_hash=hashed,
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
            office=self.office,
        )
        self.supervisor = UserAccount.objects.create(
            login_id="SUP-218",
            given_name="Ramon",
            family_name="Bautista",
            passcode_hash=hashed,
            role=UserAccount.Role.UNIT_STAFF,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        )
        self.unit = Unit.objects.create(
            name="FMS Confirm Unit 218",
            supervision_group=Unit.SupervisionGroup.UNDER_DIRECTOR,
            request_form_details="FMS form.",
            supervisor=self.supervisor,
        )
        self.supervisor.unit = self.unit
        self.supervisor.save(update_fields=["unit"])

        self.sr = ServiceRequest.objects.create(
            request_number="SR-2026-21801",
            source=ServiceRequest.Source.WEB,
            room_number="201",
            details="Replace flickering LED panel in periodical section.",
            status=ServiceRequest.Status.PROCESSED,
            office=self.office,
            building=self.building,
            requester=self.requester,
            unit=self.unit,
        )
        self.task = Task.objects.create(
            description="Install new 40W LED flat panel fixture.",
            priority_level=PriorityLevel.YELLOW,
            planned_start=datetime(2026, 5, 11, 8, 0, tzinfo=MANILA_TZ),
            planned_end=datetime(2026, 5, 11, 11, 0, tzinfo=MANILA_TZ),
            actual_start=datetime(2026, 5, 11, 8, 30, tzinfo=MANILA_TZ),
            actual_finish=datetime(2026, 5, 11, 9, 45, tzinfo=MANILA_TZ),
            status=Task.Status.FINISHED,
            request=self.sr,
        )
        self.client.post(
            reverse("requester:login"),
            data={"login_id": self.requester.login_id, "passcode": self.passcode},
            secure=True,
        )

    def tearDown(self) -> None:
        cache.clear()

    def test_no_default_checked_radio_missing_or_invalid_rating_blocked_400_and_valid_1_to_5_confirms_with_utc8(self) -> None:
        detail_url = reverse("requester:request_detail", kwargs={"request_id": self.sr.request_id})
        confirm_url = reverse("requester:task_confirm", kwargs={"request_id": self.sr.request_id})

        detail_html = self.client.get(detail_url, secure=True).content.decode("utf-8")
        self.assertIn("required — select 1 to 5 stars", detail_html)
        self.assertNotIn("defaults to Fair", detail_html)
        self.assertNotIn("checked", detail_html)

        # Missing rating, legacy "Fair" string, 0, and 6 are all rejected with HTTP 400 and zero default applied
        for bad_rating in ("", "Fair", "0", "6", "-1"):
            with self.subTest(bad_rating=bad_rating):
                bad = self.client.post(
                    confirm_url,
                    data={"satisfaction_rating": bad_rating, "feedback": "Attempt without valid 1..5 rating"},
                    headers={"HX-Request": "true"},
                    secure=True,
                )
                self.assertEqual(bad.status_code, 400)
                self.assertIn("Please select a star rating from 1 to 5.", bad.content.decode("utf-8"))
                self.task.refresh_from_db()
                self.assertEqual(self.task.status, Task.Status.FINISHED)
                self.assertIsNone(self.task.satisfaction_rating)
                self.assertIsNone(self.task.confirmed_at)

        # Audit failure rolls back confirmation completely
        with patch("requester.services.AuditLogEntry.objects.create", side_effect=DatabaseError("audit down")):
            fail = self.client.post(
                confirm_url,
                data={"satisfaction_rating": "5", "feedback": "Great job!"},
                headers={"HX-Request": "true"},
                secure=True,
            )
        self.assertEqual(fail.status_code, 500)
        self.task.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.FINISHED)
        self.assertIsNone(self.task.satisfaction_rating)

        # Valid 5-star confirmation saves integer rating, feedback, confirmed_at (UTC+08:00), and Status change audit
        ok = self.client.post(
            confirm_url,
            data={"satisfaction_rating": "5", "feedback": "Fast, clean installation with zero glare."},
            headers={"HX-Request": "true"},
            secure=True,
        )
        self.assertEqual(ok.status_code, 200)
        ok_html = ok.content.decode("utf-8")
        self.assertIn("5 / 5 stars", ok_html)
        self.assertIn("UTC+08:00", ok_html)
        self.task.refresh_from_db()
        self.assertEqual(self.task.status, Task.Status.CONFIRMED)
        self.assertEqual(self.task.satisfaction_rating, 5)
        self.assertEqual(self.task.feedback, "Fast, clean installation with zero glare.")
        self.assertIsNotNone(self.task.confirmed_at)
        self.assertTrue(
            AuditLogEntry.objects.filter(
                user=self.requester,
                request=self.sr,
                action=AuditLogEntry.Action.STATUS_CHANGE,
                old_value=Task.Status.FINISHED,
                new_value=Task.Status.CONFIRMED,
            ).exists()
        )
