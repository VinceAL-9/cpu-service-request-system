"""Forms for validating Crew HTTP boundary inputs (SRS v3.1: split names, On Leave, no trade/employment_type)."""

from django import forms
from django.conf import settings

from core.models import CrewMember, NAME_VALIDATOR, PlumbingArea


class CrewFilterForm(forms.Form):
    """Validate optional filter and pagination parameters for crew listings."""

    status = forms.ChoiceField(
        choices=[("", "Any"), *CrewMember.Status.choices],
        required=False,
    )
    limit = forms.IntegerField(min_value=1, required=False)
    offset = forms.IntegerField(min_value=0, required=False)

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        default_size = int(getattr(settings, "CREW_LIST_DEFAULT_PAGE_SIZE", 25))
        self.fields["limit"].widget.attrs.update({"placeholder": str(default_size), "inputmode": "numeric"})

    def clean_limit(self) -> int | None:
        limit: int | None = self.cleaned_data.get("limit")
        if limit is None:
            return None
        max_page_size = int(getattr(settings, "CREW_LIST_MAX_PAGE_SIZE", 100))
        if limit > max_page_size:
            raise forms.ValidationError(f"limit must not exceed {max_page_size}.")
        return limit


class CrewMemberForm(forms.Form):
    """Validate Unit staff inputs for adding or editing a unit CrewMember (FR-038, FR-065, DR-114, DR-115)."""

    given_name = forms.CharField(
        max_length=50,
        required=True,
        strip=True,
        validators=[NAME_VALIDATOR],
        label="Given name",
    )
    family_name = forms.CharField(
        max_length=50,
        required=True,
        strip=True,
        validators=[NAME_VALIDATOR],
        label="Family name",
    )
    maintenance_level = forms.IntegerField(
        min_value=1,
        max_value=4,
        required=True,
        label="Maintenance level (1–4)",
    )
    plumbing_area = forms.ChoiceField(
        choices=PlumbingArea.choices,
        required=False,
        initial=PlumbingArea.NONE,
        label="Plumbing area (optional)",
    )
    status = forms.ChoiceField(
        choices=[
            ("", "Keep current"),
            (CrewMember.Status.AVAILABLE, CrewMember.Status.AVAILABLE.label),
            (CrewMember.Status.ON_LEAVE, CrewMember.Status.ON_LEAVE.label),
        ],
        required=False,
        label="Manual availability override",
    )

    def clean_plumbing_area(self) -> str:
        return self.cleaned_data.get("plumbing_area") or PlumbingArea.NONE

    def apply_error_accessibility_attrs(self) -> None:
        """Mark invalid fields with aria-invalid and aria-describedby (NFR-015)."""
        for field_name in self.errors:
            if field_name in self.fields:
                self.fields[field_name].widget.attrs["aria-invalid"] = "true"
                self.fields[field_name].widget.attrs["aria-describedby"] = f"id_{field_name}_error"

    def clean(self) -> dict[str, object]:
        cleaned_data = super().clean() or {}
        self.apply_error_accessibility_attrs()
        return cleaned_data


class CrewStatusToggleForm(forms.Form):
    """Validate crew status toggle strictly between Available and On Leave (FR-065, DR-103)."""

    status = forms.ChoiceField(
        choices=[
            (CrewMember.Status.AVAILABLE, CrewMember.Status.AVAILABLE.label),
            (CrewMember.Status.ON_LEAVE, CrewMember.Status.ON_LEAVE.label),
        ],
        required=True,
        error_messages={
            "required": "Status must be Available or On Leave.",
            "invalid_choice": "Status must be Available or On Leave.",
        },
    )
