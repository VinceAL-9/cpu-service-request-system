"""Forms for the Unit Director interface (IF-011, SRS v3.1)."""

from django import forms

from core.models import Unit
from core.triage import (
    REQUEST_TYPE_CHOICES,
    SLA_PRIORITY_CHOICES,
    TRIAGE_CATEGORY_CHOICES,
    unit_has_active_supervisor,
)


def _active_units_queryset():
    return Unit.objects.select_related("supervisor", "secretary").filter(is_active=True).order_by(
        "supervision_group", "name", "unit_id"
    )


class DirectorLoginForm(forms.Form):
    """Validate Unit Director Employee ID and dynamic passcode submission (FR-047, DR-090)."""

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


class RequesterRejectionForm(forms.Form):
    """Validate Director requester rejection reason input (FR-054, DR-083)."""

    rejection_reason = forms.CharField(required=False, strip=True)


class DirectorEscalateToVPAForm(forms.Form):
    """Validate Unit Director mandatory escalation note when forwarding to VPA (FR-078, DR-111)."""

    escalation_note = forms.CharField(required=False, strip=True)


class EscalatedDeclineForm(forms.Form):
    """Validate Unit Director decline reason for escalated request-tasks (FR-048, DR-031)."""

    decline_reason = forms.CharField(required=False, strip=True)


class Phase3TriageForm(forms.Form):
    """Validate Unit Director Phase 3 triage, classification, SLA priority, and unit routing (FR-076, FR-077, NFR-015)."""

    request_type = forms.ChoiceField(
        choices=[("", "Select request type"), *REQUEST_TYPE_CHOICES],
        required=True,
        label="Request type",
        help_text="Classify as Maintenance/Operations or a long-term Project.",
        error_messages={
            "required": "Please select a request type.",
            "invalid_choice": "Please select a valid request type.",
        },
    )
    triage_category = forms.ChoiceField(
        choices=[("", "Select standard category (17 items)"), *TRIAGE_CATEGORY_CHOICES],
        required=True,
        label="Standard category",
        help_text="Choose one of the 17 standardized campus service categories.",
        error_messages={
            "required": "Please select a category.",
            "invalid_choice": "Please select a valid category.",
        },
    )
    priority_level = forms.ChoiceField(
        choices=[("", "Select layered SLA priority"), *SLA_PRIORITY_CHOICES],
        required=True,
        label="Layered SLA priority",
        help_text="Target completion is auto-calculated in working days (UTC+08:00) from submission.",
        error_messages={
            "required": "Please select a priority level.",
            "invalid_choice": "Please select a valid priority level.",
        },
    )
    unit = forms.ModelChoiceField(
        queryset=Unit.objects.none(),
        required=True,
        empty_label="Select responsible unit",
        label="Responsible unit",
        help_text="In Charge auto-populates from the selected unit's assigned supervisor.",
        error_messages={
            "required": "Please select a responsible unit.",
            "invalid_choice": "Please select a valid active responsible unit.",
        },
    )
    other_unit_contact = forms.CharField(
        max_length=100,
        required=False,
        strip=True,
        label="Point of contact / In Charge (for Other Units without directory supervisor)",
        help_text="Required only when routing to an Other Units entry with no active supervisor in the directory.",
        widget=forms.TextInput(
            attrs={
                "maxlength": 100,
                "placeholder": "e.g., Engr. Roberto Lim (EMS Focal Person)",
            }
        ),
        error_messages={
            "max_length": "Point-of-contact name must be at most 100 characters.",
        },
    )

    def __init__(self, *args: object, prefix_id: str = "", **kwargs: object) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self.fields["unit"].queryset = _active_units_queryset()  # type: ignore[attr-defined]
        self.prefix_id = prefix_id

    def apply_error_accessibility_attrs(self) -> None:
        """Mark invalid fields with aria-invalid and aria-describedby (NFR-015)."""
        suffix = f"_{self.prefix_id}" if self.prefix_id else ""
        for field_name in self.errors:
            if field_name in self.fields:
                self.fields[field_name].widget.attrs["aria-invalid"] = "true"
                self.fields[field_name].widget.attrs["aria-describedby"] = f"id_{field_name}{suffix}_error"

    def clean(self) -> dict[str, object]:
        cleaned_data = super().clean() or {}
        selected_unit: Unit | None = cleaned_data.get("unit")  # type: ignore[assignment]
        manual_contact = (cleaned_data.get("other_unit_contact") or "").strip()

        if selected_unit is not None and not unit_has_active_supervisor(selected_unit) and not manual_contact:
            self.add_error(
                "other_unit_contact",
                "Please enter a point-of-contact name for this unit.",
            )

        self.apply_error_accessibility_attrs()
        return cleaned_data
