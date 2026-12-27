"""Local preview mode: sample data and one-click sign-in for each SRS v3.1 role.

Only active when settings.PREVIEW_MODE is on, which `manage.py preview` sets
and which is never on while DATABASE_URL points at a real database.
"""

from __future__ import annotations

from datetime import timedelta

from django.conf import settings
from django.db import transaction
from django.http import Http404, HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.utils import timezone

from core.auth import get_role_home_url, hash_passcode, login_user
from core.models import Building, CrewMember, Office, ServiceRequest, Unit, UserAccount

Role = UserAccount.Role

# slug -> (login_id, passcode, role). Passcodes satisfy NFR-014 dynamic complexity.
PREVIEW_ACCOUNTS = {
    "vpa": ("PREVIEW-VPA", "PreviewVpa#2026", Role.VPA),
    "director": ("PREVIEW-DIR", "PreviewDir#2026", Role.UNIT_DIRECTOR),
    "unit": ("PREVIEW-UNIT", "PreviewUnit#2026", Role.UNIT_STAFF),
    "requester": ("PREVIEW-REQ", "PreviewReq#2026", Role.REQUESTER),
}

PREVIEW_ROLES = [
    {
        "slug": "requester",
        "name": "Requester",
        "person": "Prof. Liza Mendoza",
        "summary": "Submit repair requests and follow them to closure.",
    },
    {
        "slug": "unit",
        "name": "Unit staff",
        "person": "Ramon Dela Cruz",
        "summary": "Manage routed requests, tasks, execution tracking, and crew roster.",
    },
    {
        "slug": "director",
        "name": "Unit Director",
        "person": "Engr. Marco Reyes",
        "summary": "Triage incoming requests, review escalations, and monitor units.",
    },
    {
        "slug": "vpa",
        "name": "VPA",
        "person": "Dr. Maria Santos",
        "summary": "Manage service units, executive approvals, overrides, and monitoring.",
    },
]


def _account(slug: str, given_name: str, family_name: str, **extra) -> UserAccount:
    login_id, passcode, role = PREVIEW_ACCOUNTS[slug]
    account, _ = UserAccount.objects.get_or_create(
        login_id=login_id,
        defaults={
            "given_name": given_name,
            "family_name": family_name,
            "passcode_hash": hash_passcode(passcode),
            "role": role,
            "account_status": UserAccount.AccountStatus.ACTIVE,
            "privacy_consent_at": timezone.now(),
            **extra,
        },
    )
    return account


@transaction.atomic
def seed_preview_data() -> None:
    """Create the sample records the preview needs. Safe to run repeatedly."""
    office, _ = Office.objects.get_or_create(name="College of Computer Studies")
    library, _ = Office.objects.get_or_create(name="University Library")
    uy, _ = Building.objects.get_or_create(name="Uy Building", defaults={"plumbing_area": "A"})
    hall, _ = Building.objects.get_or_create(name="Roblee Science Hall", defaults={"plumbing_area": "B"})

    _account("vpa", "Maria", "Santos")
    _account("director", "Marco", "Reyes")
    supervisor = _account("unit", "Ramon", "Dela Cruz")
    requester = _account("requester", "Liza", "Mendoza", office=office, affiliation="Faculty")

    secretary, _ = UserAccount.objects.get_or_create(
        login_id="PREVIEW-SEC",
        defaults={
            "given_name": "Ana",
            "family_name": "Reyes",
            "passcode_hash": hash_passcode("PreviewSec#2026"),
            "role": Role.UNIT_STAFF,
            "account_status": UserAccount.AccountStatus.ACTIVE,
        },
    )
    unit, _ = Unit.objects.get_or_create(
        name="Facilities Maintenance and Services",
        defaults={
            "supervision_group": Unit.SupervisionGroup.UNDER_DIRECTOR,
            "request_form_details": "Include the room number and when the area is free for work.",
            "supervisor": supervisor,
            "secretary": secretary,
        },
    )
    for staff in (supervisor, secretary):
        if staff.unit_id is None:
            staff.unit = unit
            staff.save(update_fields=["unit"])

    for login_id, given_name, family_name, affiliation in [
        ("PREVIEW-FAC2", "Jose", "Villanueva", "Faculty"),
        ("PREVIEW-FAC3", "Carmen", "Aquino", "Staff"),
    ]:
        UserAccount.objects.get_or_create(
            login_id=login_id,
            defaults={
                "given_name": given_name,
                "family_name": family_name,
                "passcode_hash": hash_passcode("PreviewPend#2026"),
                "role": Role.REQUESTER,
                "affiliation": affiliation,
                "office": library,
                "account_status": UserAccount.AccountStatus.PENDING,
                "privacy_consent_at": timezone.now(),
            },
        )

    now = timezone.now()
    S = ServiceRequest.Status
    requests = [
        ("SR-2026-00101", "Plumbing", "Repair", "Leaking faucet in the faculty lounge sink.", "UB-201", uy, unit, S.ROUTED, 0, ""),
        ("SR-2026-00102", "Carpentry", "Replacement", "Cabinet door hinge is broken in the faculty room.", "UB-305", uy, unit, S.PROCESSED, 2, ""),
        ("SR-2026-00103", "Office Renovation", "Others", "Realign the partition beside the dean's office.", "UB-102", uy, unit, S.DECLINED, 5, "Deferred to the next fiscal quarter."),
        ("SR-2026-00104", "Repainting", "Inspection", "Peeling paint on the stairwell walls, second floor.", "RS-210", hall, None, S.SUBMITTED, 1, ""),
    ]
    for number, job, category, details, room, building, req_unit, status, days_ago, reason in requests:
        ServiceRequest.objects.get_or_create(
            request_number=number,
            defaults={
                "job_type": job,
                "work_category": category,
                "other_category_text": "Partition realignment" if category == "Others" else "",
                "details": details,
                "room_number": room,
                "status": status,
                "decline_reason": reason,
                "submitted_at": now - timedelta(days=days_ago),
                "requester": requester,
                "office": office,
                "building": building,
                "unit": req_unit,
            },
        )

    for given_name, family_name, level in [
        ("Pedro", "Garcia", 3),
        ("Juan", "Lopez", 2),
        ("Mario", "Bautista", 1),
    ]:
        CrewMember.objects.get_or_create(
            given_name=given_name,
            family_name=family_name,
            defaults={"maintenance_level": level, "unit": unit},
        )


def _require_preview() -> None:
    if not getattr(settings, "PREVIEW_MODE", False):
        raise Http404


def preview_home_view(request: HttpRequest) -> HttpResponse:
    """List the roles so a reviewer can enter each one with a single click."""
    _require_preview()
    return render(request, "core/preview.html", {"roles": PREVIEW_ROLES})


def preview_enter_view(request: HttpRequest, role: str) -> HttpResponse:
    """Sign in as the sample account for a role and open that role's home page."""
    _require_preview()
    if role not in PREVIEW_ACCOUNTS:
        raise Http404
    login_id = PREVIEW_ACCOUNTS[role][0]
    account = UserAccount.objects.filter(login_id=login_id).first()
    if account is None:
        seed_preview_data()
        account = UserAccount.objects.get(login_id=login_id)
    login_user(request, account)
    return redirect(get_role_home_url(account.role))
