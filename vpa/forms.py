"""Forms for validating VPA HTTP boundary inputs (SRS v3.1: Employee ID, dynamic passcode, no budget_limit)."""

from django import forms
from django.core.exceptions import ValidationError

from core.models import Unit
from core.triage import (
    REQUEST_TYPE_CHOICES,
    SLA_PRIORITY_CHOICES,
    TRIAGE_CATEGORY_CHOICES,
    unit_has_active_supervisor,
)
from vpa.services import (
    INVALID_VALUES_MESSAGE,
    OVERRIDE_REASON_MAX_LENGTH,
    OVERRIDE_REASON_REQUIRED_MESSAGE,
    OVERRIDE_REASON_TOO_LONG_MESSAGE,
    UNIT_ALREADY_EXISTS_MESSAGE,
    UNIT_NAME_MAX_LENGTH,
    UNIT_REQUEST_FORM_DETAILS_MAX_LENGTH,
    VPA_OVERRIDE_ACTIONS,
    get_eligible_unit_staff,
)


class VPALoginForm(forms.Form):
    """Validate VPA Employee ID and dynamic passcode submission (FR-047, DR-090)."""

    login_id = forms.CharField(
        max_length=20,
        strip=True,
        required=True,
        label="Employee ID",
    )
    passcode = forms.CharField(
        required=True,
        strip=False,
        label="Passcode",
        widget=forms.PasswordInput(render_value=False),
    )


class UnitRegistrationForm(forms.Form):
    """Validate VPA unit registration inputs (FR-049, no budget_limit)."""

    name = forms.CharField(
        max_length=UNIT_NAME_MAX_LENGTH,
        strip=True,
        required=True,
        label="Unit name",
        error_messages={
            "required": INVALID_VALUES_MESSAGE,
            "max_length": INVALID_VALUES_MESSAGE,
        },
    )
    supervision_group = forms.ChoiceField(
        choices=Unit.SupervisionGroup.choices,
        initial=Unit.SupervisionGroup.UNDER_DIRECTOR,
        required=True,
        label="Supervision group",
        error_messages={
            "required": INVALID_VALUES_MESSAGE,
            "invalid_choice": INVALID_VALUES_MESSAGE,
        },
    )
    supervisor = forms.ModelChoiceField(
        queryset=get_eligible_unit_staff(),
        required=False,
        empty_label="Select supervisor (optional for Other Units)",
        label="Supervisor (In Charge)",
        error_messages={
            "required": INVALID_VALUES_MESSAGE,
            "invalid_choice": INVALID_VALUES_MESSAGE,
        },
    )
    secretary = forms.ModelChoiceField(
        queryset=get_eligible_unit_staff(),
        required=False,
        empty_label="None (optional)",
        label="Secretary (optional)",
        error_messages={
            "invalid_choice": INVALID_VALUES_MESSAGE,
        },
    )
    request_form_details = forms.CharField(
        max_length=UNIT_REQUEST_FORM_DETAILS_MAX_LENGTH,
        strip=True,
        required=True,
        label="Request form details",
        widget=forms.Textarea(attrs={"rows": 4}),
        error_messages={
            "required": INVALID_VALUES_MESSAGE,
            "max_length": INVALID_VALUES_MESSAGE,
        },
    )

    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        staff_qs = get_eligible_unit_staff()
        self.fields["supervisor"].queryset = staff_qs  # type: ignore[attr-defined]
        self.fields["secretary"].queryset = staff_qs  # type: ignore[attr-defined]
        self.error_code: str = ""

    def clean_name(self) -> str:
        name: str = self.cleaned_data["name"].strip()
        if not name or len(name) > UNIT_NAME_MAX_LENGTH:
            self.error_code = "invalid_values"
            raise ValidationError(INVALID_VALUES_MESSAGE, code="invalid_values")
        if Unit.objects.filter(name__iexact=name).exists():
            self.error_code = "duplicate_unit"
            raise ValidationError(UNIT_ALREADY_EXISTS_MESSAGE, code="duplicate_unit")
        return name

    def clean_request_form_details(self) -> str:
        details: str = self.cleaned_data["request_form_details"].strip()
        if not details or len(details) > UNIT_REQUEST_FORM_DETAILS_MAX_LENGTH:
            self.error_code = self.error_code or "invalid_values"
            raise ValidationError(INVALID_VALUES_MESSAGE, code="invalid_values")
        return details

    def clean(self) -> dict[str, object]:
        cleaned_data = super().clean() or {}
        group = cleaned_data.get("supervision_group")
        supervisor = cleaned_data.get("supervisor")
        if group == Unit.SupervisionGroup.UNDER_DIRECTOR and supervisor is None:
            self.error_code = self.error_code or "invalid_values"
            self.add_error("supervisor", INVALID_VALUES_MESSAGE)
        return cleaned_data


class UnitUpdateForm(UnitRegistrationForm):
    """Validate VPA unit updates including active/inactive soft-deactivation toggle (FR-049)."""

    is_active = forms.BooleanField(
        required=False,
        label="Unit is active",
    )

    def __init__(self, *args: object, unit_id: int, **kwargs: object) -> None:
        self.unit_id = unit_id
        super().__init__(*args, **kwargs)

    def clean_name(self) -> str:
        name: str = self.cleaned_data["name"].strip()
        if not name or len(name) > UNIT_NAME_MAX_LENGTH:
            self.error_code = "invalid_values"
            raise ValidationError(INVALID_VALUES_MESSAGE, code="invalid_values")
        if Unit.objects.filter(name__iexact=name).exclude(unit_id=self.unit_id).exists():
            self.error_code = "duplicate_unit"
            raise ValidationError(UNIT_ALREADY_EXISTS_MESSAGE, code="duplicate_unit")
        return name


class RequesterRejectionForm(forms.Form):
    """Validate VPA requester rejection reason input (FR-054, DR-083)."""

    rejection_reason = forms.CharField(required=False, strip=True)


class EscalatedDeclineForm(forms.Form):
    """Validate VPA decline reason for escalated requests (FR-048)."""

    decline_reason = forms.CharField(required=False, strip=True)


class VPAOverrideForm(forms.Form):
    """Validate VPA executive override of Unit Director routing, priority, or approval/decline decision (FR-079, DR-113)."""

    DECISION_CHOICES = (
        ("reroute", "Override routing / responsible unit"),
        ("reprioritize", "Override layered SLA priority"),
        ("approve", "Override to Approved (Processed / Pending)"),
        ("decline", "Override to Declined (Declined / Discarded)"),
    )

    decision_action = forms.ChoiceField(
        choices=DECISION_CHOICES,
        required=True,
        label="Override decision",
        error_messages={
            "required": "Please select an override action.",
            "invalid_choice": "Please select a valid override action.",
        },
    )
    unit = forms.ModelChoiceField(
        queryset=Unit.objects.none(),
        required=False,
        empty_label="Keep current unit (or select new unit)",
        label="Target responsible unit",
        error_messages={"invalid_choice": "Please select a valid active service unit."},
    )
    priority_level = forms.ChoiceField(
        choices=[("", "Keep current priority (or select new SLA tier)"), *SLA_PRIORITY_CHOICES],
        required=False,
        label="Layered SLA priority",
        error_messages={"invalid_choice": "Please select a valid layered SLA priority."},
    )
    request_type = forms.ChoiceField(
        choices=[("", "Keep current request type"), *REQUEST_TYPE_CHOICES],
        required=False,
        label="Request type (optional)",
    )
    triage_category = forms.ChoiceField(
        choices=[("", "Keep current category"), *TRIAGE_CATEGORY_CHOICES],
        required=False,
        label="Standard category (optional)",
    )
    other_unit_contact = forms.CharField(
        max_length=100,
        required=False,
        strip=True,
        label="Point of contact / In Charge (for Other Units)",
    )
    decline_reason = forms.CharField(
        max_length=500,
        required=False,
        strip=True,
        label="Decline reason (optional; defaults to override reason)",
        widget=forms.Textarea(attrs={"rows": 2, "maxlength": 500}),
    )
    vpa_override_reason = forms.CharField(
        max_length=OVERRIDE_REASON_MAX_LENGTH,
        required=True,
        strip=True,
        label="Mandatory VPA override reason",
        widget=forms.Textarea(
            attrs={
                "rows": 3,
                "maxlength": OVERRIDE_REASON_MAX_LENGTH,
                "placeholder": "State the executive reason for overriding the prior decision (1–500 characters)...",
            }
        ),
        error_messages={
            "required": OVERRIDE_REASON_REQUIRED_MESSAGE,
            "max_length": OVERRIDE_REASON_TOO_LONG_MESSAGE,
        },
    )

    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self.fields["unit"].queryset = (  # type: ignore[attr-defined]
            Unit.objects.select_related("supervisor", "secretary")
            .filter(is_active=True)
            .order_by("supervision_group", "name", "unit_id")
        )

    def apply_error_accessibility_attrs(self) -> None:
        for field_name in self.errors:
            if field_name in self.fields:
                self.fields[field_name].widget.attrs["aria-invalid"] = "true"
                self.fields[field_name].widget.attrs["aria-describedby"] = f"id_{field_name}_error"

    def clean_vpa_override_reason(self) -> str:
        reason = (self.cleaned_data.get("vpa_override_reason") or "").strip()
        if not reason:
            raise ValidationError(OVERRIDE_REASON_REQUIRED_MESSAGE, code="reason_required")
        if len(reason) > OVERRIDE_REASON_MAX_LENGTH:
            raise ValidationError(OVERRIDE_REASON_TOO_LONG_MESSAGE, code="reason_too_long")
        return reason

    def clean(self) -> dict[str, object]:
        cleaned_data = super().clean() or {}
        action = cleaned_data.get("decision_action")
        unit: Unit | None = cleaned_data.get("unit")  # type: ignore[assignment]
        prio = (cleaned_data.get("priority_level") or "").strip()
        contact = (cleaned_data.get("other_unit_contact") or "").strip()

        if action and action not in VPA_OVERRIDE_ACTIONS:
            self.add_error("decision_action", "Please select a valid override action.")
        if action == "reroute":
            if unit is None:
                self.add_error("unit", "Please select a target responsible unit.")
            elif not unit_has_active_supervisor(unit) and not contact:
                self.add_error("other_unit_contact", "Please enter a point-of-contact name for this unit.")
        if action == "reprioritize" and not prio:
            self.add_error("priority_level", "Please select a new layered SLA priority.")

        self.apply_error_accessibility_attrs()
        return cleaned_data
