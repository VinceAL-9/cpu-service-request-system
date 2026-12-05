"""Forms for validating Crew HTTP boundary query inputs."""

from django import forms
from django.conf import settings

from core.models import CrewMember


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
