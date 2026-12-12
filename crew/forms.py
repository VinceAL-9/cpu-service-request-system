"""Forms for validating Crew HTTP boundary query inputs."""

from django import forms
from django.conf import settings

from core.models import CrewMember, NAME_VALIDATOR, PlumbingArea


class CrewFilterForm(forms.Form):
    """Validate optional filter and pagination parameters for crew listings."""

    status = forms.ChoiceField(
        choices=[("", "Any"), *CrewMember.Status.choices],
        required=False,
    )
    trade = forms.ChoiceField(
        choices=[("", "Any"), *CrewMember.Trade.choices],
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
    """Validate Unit staff inputs for adding or editing a unit CrewMember (UC-11, BR-004, DR-014..DR-018, DR-058, DR-064)."""

    full_name = forms.CharField(
        max_length=100,
        required=True,
        strip=True,
        validators=[NAME_VALIDATOR],
        label="Full name",
    )
    trade = forms.ChoiceField(
        choices=CrewMember.Trade.choices,
        required=True,
        label="Trade",
    )
    maintenance_level = forms.IntegerField(
        min_value=1,
        max_value=4,
        required=True,
        label="Maintenance level (1–4)",
    )
    employment_type = forms.ChoiceField(
        choices=CrewMember.EmploymentType.choices,
        required=True,
        label="Employment type",
    )
    plumbing_area = forms.ChoiceField(
        choices=PlumbingArea.choices,
        required=False,
        initial=PlumbingArea.NONE,
        label="Plumbing area (for plumbers)",
    )
    status = forms.ChoiceField(
        choices=[
            ("", "Keep current"),
            (CrewMember.Status.AVAILABLE, CrewMember.Status.AVAILABLE.label),
            (CrewMember.Status.UNAVAILABLE, CrewMember.Status.UNAVAILABLE.label),
        ],
        required=False,
        label="Manual availability override",
    )

    def clean(self) -> dict[str, object]:
        cleaned_data = super().clean()
        trade = cleaned_data.get("trade")
        plumbing_area = cleaned_data.get("plumbing_area") or PlumbingArea.NONE
        if trade == CrewMember.Trade.PLUMBING:
            if plumbing_area not in (PlumbingArea.A, PlumbingArea.B):
                self.add_error(
                    "plumbing_area",
                    "Plumbing area (Area A or Area B) is required for plumbers.",
                )
        else:
            cleaned_data["plumbing_area"] = PlumbingArea.NONE
        return cleaned_data
