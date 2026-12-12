"""Forms for validating Requester HTTP boundary inputs (IF-002, FR-011)."""

from django import forms
from django.core.exceptions import ValidationError

from core.models import ServiceRequest, UserAccount
from requester.services import (
    AFFILIATION_MAX_LENGTH,
    AFFILIATION_REQUIRED_MESSAGE,
    AFFILIATION_TOO_LONG_MESSAGE,
    BUILDING_REQUIRED_MESSAGE,
    DETAILS_REQUIRED_MESSAGE,
    DETAILS_TOO_LONG_MESSAGE,
    DETAILS_TOO_SHORT_MESSAGE,
    DUPLICATE_FACULTY_ID_MESSAGE,
    FACULTY_ID_MAX_LENGTH,
    FACULTY_ID_REQUIRED_MESSAGE,
    FACULTY_ID_TOO_LONG_MESSAGE,
    FULL_NAME_MAX_LENGTH,
    FULL_NAME_REQUIRED_MESSAGE,
    FULL_NAME_TOO_LONG_MESSAGE,
    JOB_TYPE_REQUIRED_MESSAGE,
    OFFICE_REQUIRED_MESSAGE,
    OTHER_CATEGORY_REQUIRED_MESSAGE,
    OTHER_CATEGORY_TEXT_MAX_LENGTH,
    OTHER_CATEGORY_TOO_LONG_MESSAGE,
    PASSCODE_LENGTH_MESSAGE,
    REQUEST_DETAILS_MAX_LENGTH,
    REQUEST_DETAILS_MIN_LENGTH,
    ROOM_NUMBER_MAX_LENGTH,
    ROOM_NUMBER_REQUIRED_MESSAGE,
    ROOM_NUMBER_TOO_LONG_MESSAGE,
    STUDENT_EXCLUDED_MESSAGE,
    UNIT_REQUIRED_MESSAGE,
    WORK_CATEGORY_REQUIRED_MESSAGE,
    RequesterRegistrationError,
    _get_requester_passcode_length,
    is_student_affiliation,
    list_available_buildings,
    list_available_offices,
    list_available_units,
    validate_full_name,
)


class RequesterLoginForm(forms.Form):
    """Validate requester faculty ID and 15-character passcode submission (FR-013, DR-081)."""

    login_id = forms.CharField(
        max_length=FACULTY_ID_MAX_LENGTH,
        strip=True,
        required=False,
        label="Faculty ID",
    )
    passcode = forms.CharField(
        required=False,
        strip=False,
        label="15-character passcode",
        widget=forms.PasswordInput(render_value=False),
    )


class RequesterRegistrationForm(forms.Form):
    """Validate requester self-registration inputs (FR-011, DR-010 to DR-013, DR-063, DR-081, DR-082, CON-004, BR-006)."""

    login_id = forms.CharField(
        max_length=FACULTY_ID_MAX_LENGTH,
        strip=True,
        required=True,
        label="Faculty ID",
        error_messages={
            "required": FACULTY_ID_REQUIRED_MESSAGE,
            "max_length": FACULTY_ID_TOO_LONG_MESSAGE,
        },
    )
    full_name = forms.CharField(
        max_length=FULL_NAME_MAX_LENGTH,
        strip=True,
        required=True,
        label="Full name",
        error_messages={
            "required": FULL_NAME_REQUIRED_MESSAGE,
            "max_length": FULL_NAME_TOO_LONG_MESSAGE,
        },
    )
    passcode = forms.CharField(
        required=True,
        strip=False,
        label="15-character passcode",
        widget=forms.PasswordInput(render_value=False),
        error_messages={
            "required": PASSCODE_LENGTH_MESSAGE,
        },
    )
    affiliation = forms.CharField(
        max_length=AFFILIATION_MAX_LENGTH,
        strip=True,
        required=True,
        label="Affiliation",
        error_messages={
            "required": AFFILIATION_REQUIRED_MESSAGE,
            "max_length": AFFILIATION_TOO_LONG_MESSAGE,
        },
    )
    office = forms.ModelChoiceField(
        queryset=list_available_offices(),
        required=True,
        empty_label="Select office",
        label="Office",
        error_messages={
            "required": OFFICE_REQUIRED_MESSAGE,
            "invalid_choice": OFFICE_REQUIRED_MESSAGE,
        },
    )
    privacy_consent = forms.BooleanField(
        required=True,
        label="I consent to the processing of my personal data under RA 10173 (Data Privacy Act of 2012).",
        error_messages={
            "required": "You must consent to data processing under RA 10173 before registering.",
        },
    )

    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self.fields["office"].queryset = list_available_offices()  # type: ignore[attr-defined]
        self.error_code: str = ""

    def clean_login_id(self) -> str:
        login_id: str = (self.cleaned_data.get("login_id") or "").strip()
        if not login_id:
            self.error_code = self.error_code or "faculty_id_required"
            raise ValidationError(FACULTY_ID_REQUIRED_MESSAGE, code="faculty_id_required")
        if len(login_id) > FACULTY_ID_MAX_LENGTH:
            self.error_code = self.error_code or "faculty_id_too_long"
            raise ValidationError(FACULTY_ID_TOO_LONG_MESSAGE, code="faculty_id_too_long")
        if UserAccount.objects.filter(login_id__iexact=login_id).exists():
            self.error_code = "duplicate_faculty_id"
            raise ValidationError(DUPLICATE_FACULTY_ID_MESSAGE, code="duplicate_faculty_id")
        return login_id

    def clean_full_name(self) -> str:
        raw_full_name: str = self.cleaned_data.get("full_name") or ""
        try:
            return validate_full_name(raw_full_name)
        except RequesterRegistrationError as exc:
            self.error_code = self.error_code or exc.error_code
            raise ValidationError(exc.message, code=exc.error_code) from exc

    def clean_passcode(self) -> str:
        passcode: str = self.cleaned_data.get("passcode") or ""
        if len(passcode) != _get_requester_passcode_length():
            self.error_code = self.error_code or "invalid_passcode_length"
            raise ValidationError(PASSCODE_LENGTH_MESSAGE, code="invalid_passcode_length")
        return passcode

    def clean_affiliation(self) -> str:
        affiliation: str = (self.cleaned_data.get("affiliation") or "").strip()
        if not affiliation:
            self.error_code = self.error_code or "affiliation_required"
            raise ValidationError(AFFILIATION_REQUIRED_MESSAGE, code="affiliation_required")
        if len(affiliation) > AFFILIATION_MAX_LENGTH:
            self.error_code = self.error_code or "affiliation_too_long"
            raise ValidationError(AFFILIATION_TOO_LONG_MESSAGE, code="affiliation_too_long")
        if is_student_affiliation(affiliation):
            self.error_code = "student_excluded"
            raise ValidationError(STUDENT_EXCLUDED_MESSAGE, code="student_excluded")
        return affiliation


class ServiceRequestForm(forms.Form):
    """Validate requester New Request submission (FR-015, DR-021..025, DR-065..067, BR-003)."""

    unit = forms.ModelChoiceField(
        queryset=list_available_units(),
        required=True,
        empty_label="Select service unit",
        label="Service unit",
        error_messages={
            "required": UNIT_REQUIRED_MESSAGE,
            "invalid_choice": UNIT_REQUIRED_MESSAGE,
        },
    )
    job_type = forms.ChoiceField(
        choices=[("", "Select job type"), *ServiceRequest.JobType.choices],
        required=True,
        label="Job type",
        error_messages={
            "required": JOB_TYPE_REQUIRED_MESSAGE,
            "invalid_choice": JOB_TYPE_REQUIRED_MESSAGE,
        },
    )
    work_category = forms.ChoiceField(
        choices=[("", "Select work category"), *ServiceRequest.WorkCategory.choices],
        required=True,
        label="Work category",
        error_messages={
            "required": WORK_CATEGORY_REQUIRED_MESSAGE,
            "invalid_choice": WORK_CATEGORY_REQUIRED_MESSAGE,
        },
    )
    other_category_text = forms.CharField(
        max_length=OTHER_CATEGORY_TEXT_MAX_LENGTH,
        strip=True,
        required=False,
        label="Other category details",
        widget=forms.TextInput(
            attrs={
                "maxlength": OTHER_CATEGORY_TEXT_MAX_LENGTH,
                "placeholder": "e.g., Welding, Glass replacement",
            }
        ),
        error_messages={
            "max_length": OTHER_CATEGORY_TOO_LONG_MESSAGE,
        },
    )
    details = forms.CharField(
        min_length=REQUEST_DETAILS_MIN_LENGTH,
        max_length=REQUEST_DETAILS_MAX_LENGTH,
        strip=True,
        required=True,
        label="Details",
        widget=forms.Textarea(
            attrs={
                "rows": 4,
                "minlength": REQUEST_DETAILS_MIN_LENGTH,
                "maxlength": REQUEST_DETAILS_MAX_LENGTH,
                "placeholder": "e.g., Leaking faucet in Room 204 since Monday morning; floor is wet.",
            }
        ),
        error_messages={
            "required": DETAILS_REQUIRED_MESSAGE,
            "min_length": DETAILS_TOO_SHORT_MESSAGE,
            "max_length": DETAILS_TOO_LONG_MESSAGE,
        },
    )
    room_number = forms.CharField(
        max_length=ROOM_NUMBER_MAX_LENGTH,
        strip=True,
        required=True,
        label="Room number",
        widget=forms.TextInput(
            attrs={
                "maxlength": ROOM_NUMBER_MAX_LENGTH,
                "placeholder": "e.g., 204 or Lab 3",
            }
        ),
        error_messages={
            "required": ROOM_NUMBER_REQUIRED_MESSAGE,
            "max_length": ROOM_NUMBER_TOO_LONG_MESSAGE,
        },
    )
    office = forms.ModelChoiceField(
        queryset=list_available_offices(),
        required=True,
        empty_label="Select office",
        label="Office",
        error_messages={
            "required": OFFICE_REQUIRED_MESSAGE,
            "invalid_choice": OFFICE_REQUIRED_MESSAGE,
        },
    )
    building = forms.ModelChoiceField(
        queryset=list_available_buildings(),
        required=True,
        empty_label="Select building",
        label="Building",
        error_messages={
            "required": BUILDING_REQUIRED_MESSAGE,
            "invalid_choice": BUILDING_REQUIRED_MESSAGE,
        },
    )

    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self.fields["unit"].queryset = list_available_units()  # type: ignore[attr-defined]
        self.fields["office"].queryset = list_available_offices()  # type: ignore[attr-defined]
        self.fields["building"].queryset = list_available_buildings()  # type: ignore[attr-defined]

    def apply_error_accessibility_attrs(self) -> None:
        """Mark widgets with aria-invalid and aria-describedby when field errors exist."""
        for field_name in self.errors:
            if field_name in self.fields:
                self.fields[field_name].widget.attrs["aria-invalid"] = "true"
                self.fields[field_name].widget.attrs["aria-describedby"] = f"id_{field_name}_error"

    def clean(self) -> dict[str, object]:
        cleaned_data = super().clean() or {}
        work_category = cleaned_data.get("work_category")
        other_text = (cleaned_data.get("other_category_text") or "").strip()

        if work_category == ServiceRequest.WorkCategory.OTHERS:
            if not other_text:
                self.add_error("other_category_text", OTHER_CATEGORY_REQUIRED_MESSAGE)
        else:
            cleaned_data["other_category_text"] = ""

        self.apply_error_accessibility_attrs()
        return cleaned_data


class TaskConfirmationForm(forms.Form):
    """Validate requester confirmation rating and optional feedback (FR-020, DR-032, DR-033)."""

    satisfaction_rating = forms.CharField(
        required=False,
        strip=True,
        label="Satisfaction rating",
    )
    feedback = forms.CharField(
        required=False,
        strip=True,
        label="Feedback (optional)",
        widget=forms.Textarea(attrs={"rows": 3, "maxlength": 500}),
    )


class TaskDenialForm(forms.Form):
    """Validate requester task completion denial reason (FR-021, DR-087)."""

    denial_reason = forms.CharField(
        required=False,
        strip=True,
        label="Denial reason",
        widget=forms.Textarea(attrs={"rows": 3, "maxlength": 500}),
    )
