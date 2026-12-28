"""Services for the Unit Director interface (IF-011)."""

from django.db.models import QuerySet

from core.approvals import (
    RequesterApprovalError,
    RequesterRejectionError,
    approve_pending_requester,
    list_escalated_requests_for_level,
    list_pending_requester_registrations,
    reject_pending_requester,
)
from core.auth import AuthResult, authenticate_account_with_cooldown
from core.routing import list_director_triage_inbox

from core.models import EscalationLevel, ServiceRequest, UserAccount

__all__ = [
    "RequesterApprovalError",
    "RequesterRejectionError",
    "authenticate_director",
    "director_approve_requester",
    "director_reject_requester",
    "list_director_escalated_approvals",
    "list_director_pending_requesters",
    "list_incoming_triage_requests",
]


def authenticate_director(
    *,
    login_id: str,
    passcode: str,
    path: str = "/director/login/",
) -> AuthResult:
    """Authenticate an active Unit Director with Employee ID + dynamic passcode and 5s cooldown (FR-047, NFR-014, NFR-017)."""
    normalized_login_id = (login_id or "").strip()
    return authenticate_account_with_cooldown(
        login_id=normalized_login_id,
        passcode=passcode,
        allowed_roles=frozenset({UserAccount.Role.UNIT_DIRECTOR}),
        path=path,
        label="Unit Director login",
    )


def list_director_pending_requesters() -> QuerySet[UserAccount]:
    """Return active PENDING requester registrations for IF-011 (FR-052, FR-053)."""
    return list_pending_requester_registrations()


def list_director_escalated_approvals() -> QuerySet[ServiceRequest]:
    """Return FOR APPROVAL requests escalated to the Unit Director (FR-052)."""
    return list_escalated_requests_for_level(EscalationLevel.DIRECTOR)


def director_approve_requester(*, actor: UserAccount, user_id: int) -> UserAccount:
    """Approve a PENDING requester registration via shared IF-011 service (FR-053)."""
    return approve_pending_requester(actor=actor, user_id=user_id)


def director_reject_requester(
    *,
    actor: UserAccount,
    user_id: int,
    rejection_reason: str,
) -> UserAccount:
    """Reject a PENDING requester registration via shared IF-011 service (FR-054)."""
    return reject_pending_requester(actor=actor, user_id=user_id, rejection_reason=rejection_reason)


def list_incoming_triage_requests() -> QuerySet[ServiceRequest]:
    """Return SUBMITTED requests queued in the Unit Director Phase 3 triage inbox (FR-059, FR-076)."""
    return list_director_triage_inbox()
