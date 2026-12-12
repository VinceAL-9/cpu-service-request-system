"""Forms for validating VPA HTTP boundary inputs."""

from decimal import Decimal, InvalidOperation

from django import forms
from django.core.exceptions import ValidationError

from core.models import Unit
from vpa.services import (
    INVALID_VALUES_MESSAGE,
    UNIT_ALREADY_EXISTS_MESSAGE,
    UNIT_BUDGET_DEFAULT,
    UNIT_BUDGET_MAX,
    UNIT_BUDGET_MIN,
    UNIT_NAME_MAX_LENGTH,
    UNIT_REQUEST_FORM_DETAILS_MAX_LENGTH,
    get_eligible_unit_staff,
)


class VPALoginForm(forms.Form):
    """Validate VPA preset 20-character passcode submission (AS-09, DR-081)."""

    login_id = forms.CharField(
        max_length=20,
        strip=True,
        required=False,
    )
    passcode = forms.CharField(
        required=False,
        strip=False,
        widget=forms.PasswordInput,
    )


class UnitRegistrationForm(forms.Form):
    """Validate VPA unit registration inputs (FR-004, DR-001 to DR-003, DR-078 to DR-080)."""

    name = forms.CharField(
        max_length=UNIT_NAME_MAX_LENGTH,
        strip=True,
        required=True,
        label="Unit Name",
        error_messages={
            "required": INVALID_VALUES_MESSAGE,
            "max_length": INVALID_VALUES_MESSAGE,
        },
    )
    supervisor = forms.ModelChoiceField(
        queryset=get_eligible_unit_staff(),
        required=True,
        empty_label="Select supervisor",
        label="Supervisor",
        error_messages={
            "required": INVALID_VALUES_MESSAGE,
            "invalid_choice": INVALID_VALUES_MESSAGE,
        },
    )
    secretary = forms.ModelChoiceField(
        queryset=get_eligible_unit_staff(),
        required=False,
        empty_label="None (Optional)",
        label="Secretary",
        error_messages={
            "invalid_choice": INVALID_VALUES_MESSAGE,
        },
    )
    budget_limit = forms.CharField(
        required=False,
        initial=f"{UNIT_BUDGET_DEFAULT:.2f}",
        label="Budget Limit (PHP)",
    )
    request_form_details = forms.CharField(
        max_length=UNIT_REQUEST_FORM_DETAILS_MAX_LENGTH,
        strip=True,
        required=True,
        label="Request Form Details",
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

    def clean_budget_limit(self) -> Decimal:
        raw_value: str = (self.cleaned_data.get("budget_limit") or "").strip()
        if raw_value == "":
            return UNIT_BUDGET_DEFAULT

        normalized = raw_value.replace(",", "")
        try:
            parsed = Decimal(normalized)
        except InvalidOperation as exc:
            self.error_code = self.error_code or "invalid_values"
            raise ValidationError(
                INVALID_VALUES_MESSAGE, code="invalid_values"
            ) from exc

        exponent = parsed.as_tuple().exponent
        if (
            not parsed.is_finite()
            or not isinstance(exponent, int)
            or exponent < -2
            or parsed < UNIT_BUDGET_MIN
            or parsed > UNIT_BUDGET_MAX
        ):
            self.error_code = self.error_code or "invalid_values"
            raise ValidationError(INVALID_VALUES_MESSAGE, code="invalid_values")

        return parsed.quantize(Decimal("0.01"))

    def clean_request_form_details(self) -> str:
        details: str = self.cleaned_data["request_form_details"].strip()
        if not details or len(details) > UNIT_REQUEST_FORM_DETAILS_MAX_LENGTH:
            self.error_code = self.error_code or "invalid_values"
            raise ValidationError(INVALID_VALUES_MESSAGE, code="invalid_values")
        return details


class RequesterRejectionForm(forms.Form):
    """Validate VPA requester rejection reason input (FR-010, DR-083)."""

    rejection_reason = forms.CharField(
        required=False,
        strip=True,
    )


class OverBudgetDeclineForm(forms.Form):
    """Validate VPA over-budget decline reason input (FR-003, DR-031)."""

    decline_reason = forms.CharField(
        required=False,
        strip=True,
    )
