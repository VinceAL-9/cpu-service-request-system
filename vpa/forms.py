"""Forms for validating VPA HTTP boundary inputs (SRS v3.1: Employee ID, dynamic passcode, no budget_limit)."""

from django import forms
from django.core.exceptions import ValidationError

from core.models import Unit
from vpa.services import (
    INVALID_VALUES_MESSAGE,
    UNIT_ALREADY_EXISTS_MESSAGE,
    UNIT_NAME_MAX_LENGTH,
    UNIT_REQUEST_FORM_DETAILS_MAX_LENGTH,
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
        required=True,
        empty_label="Select supervisor (In Charge)",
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
