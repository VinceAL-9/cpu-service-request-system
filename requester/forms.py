"""Forms for validating Requester HTTP boundary inputs (IF-012, SRS v3.1)."""

from django import forms
from django.core.exceptions import ValidationError

from core.auth import validate_passcode_complexity
from core.models import ServiceRequest, UserAccount
from core.storage import PhotoValidationError, ValidatedPhoto, validate_photo_upload
from requester.services import (
    AFFILIATION_MAX_LENGTH,
    AFFILIATION_REQUIRED_MESSAGE,
    AFFILIATION_TOO_LONG_MESSAGE,
    BUILDING_REQUIRED_MESSAGE,
    DETAILS_REQUIRED_MESSAGE,
    DETAILS_TOO_LONG_MESSAGE,
    DETAILS_TOO_SHORT_MESSAGE,
    DUPLICATE_EMPLOYEE_ID_MESSAGE,
    EMPLOYEE_ID_MAX_LENGTH,
    EMPLOYEE_ID_REQUIRED_MESSAGE,
    EMPLOYEE_ID_TOO_LONG_MESSAGE,
    FAMILY_NAME_REQUIRED_MESSAGE,
    GIVEN_NAME_REQUIRED_MESSAGE,
    NAME_PART_MAX_LENGTH,
    NAME_TOO_LONG_MESSAGE,
    OFFICE_REQUIRED_MESSAGE,
    OTHER_CATEGORY_REQUIRED_MESSAGE,
    OTHER_CATEGORY_TEXT_MAX_LENGTH,
    OTHER_CATEGORY_TOO_LONG_MESSAGE,
    REQUEST_DETAILS_MAX_LENGTH,
    REQUEST_DETAILS_MIN_LENGTH,
    ROOM_NUMBER_MAX_LENGTH,
    ROOM_NUMBER_REQUIRED_MESSAGE,
    ROOM_NUMBER_TOO_LONG_MESSAGE,
    STUDENT_EXCLUDED_MESSAGE,
    RequesterRegistrationError,
    is_student_affiliation,
    list_available_buildings,
    list_available_offices,
    validate_name_part,
)


class RequesterLoginForm(forms.Form):
    """Validate requester Employee ID and dynamic passcode submission (FR-057, DR-090)."""

    login_id = forms.CharField(
        max_length=EMPLOYEE_ID_MAX_LENGTH,
        strip=True,
        required=False,
        label="Employee ID",
    )
    passcode = forms.CharField(
        required=False,
        strip=False,
        label="Passcode",
        widget=forms.PasswordInput(render_value=False),
    )


class RequesterRegistrationForm(forms.Form):
    """Validate requester self-registration inputs (FR-055, DR-089, DR-090, DR-104, DR-105, NFR-014)."""

    login_id = forms.CharField(
        max_length=EMPLOYEE_ID_MAX_LENGTH,
        strip=True,
        required=True,
        label="Employee ID",
        error_messages={
            "required": EMPLOYEE_ID_REQUIRED_MESSAGE,
            "max_length": EMPLOYEE_ID_TOO_LONG_MESSAGE,
        },
    )
    given_name = forms.CharField(
        max_length=NAME_PART_MAX_LENGTH,
        strip=True,
        required=True,
        label="Given name",
        error_messages={
            "required": GIVEN_NAME_REQUIRED_MESSAGE,
            "max_length": NAME_TOO_LONG_MESSAGE,
        },
    )
    family_name = forms.CharField(
        max_length=NAME_PART_MAX_LENGTH,
        strip=True,
        required=True,
        label="Family name",
        error_messages={
            "required": FAMILY_NAME_REQUIRED_MESSAGE,
            "max_length": NAME_TOO_LONG_MESSAGE,
        },
    )
    passcode = forms.CharField(
        required=True,
        strip=False,
        label="Passcode (min. 8 chars, letter + number + symbol)",
        widget=forms.PasswordInput(render_value=False),
        error_messages={"required": "Passcode is required."},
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
            self.error_code = self.error_code or "employee_id_required"
            raise ValidationError(EMPLOYEE_ID_REQUIRED_MESSAGE, code="employee_id_required")
        if len(login_id) > EMPLOYEE_ID_MAX_LENGTH:
            self.error_code = self.error_code or "employee_id_too_long"
            raise ValidationError(EMPLOYEE_ID_TOO_LONG_MESSAGE, code="employee_id_too_long")
        if UserAccount.objects.filter(login_id__iexact=login_id).exists():
            self.error_code = "duplicate_employee_id"
            raise ValidationError(DUPLICATE_EMPLOYEE_ID_MESSAGE, code="duplicate_employee_id")
        return login_id

    def clean_given_name(self) -> str:
        try:
            return validate_name_part(self.cleaned_data.get("given_name") or "", field_label="Given name")
        except RequesterRegistrationError as exc:
            self.error_code = self.error_code or exc.error_code
            raise ValidationError(exc.message, code=exc.error_code) from exc

    def clean_family_name(self) -> str:
        try:
            return validate_name_part(self.cleaned_data.get("family_name") or "", field_label="Family name")
        except RequesterRegistrationError as exc:
            self.error_code = self.error_code or exc.error_code
            raise ValidationError(exc.message, code=exc.error_code) from exc

    def clean_passcode(self) -> str:
        passcode: str = self.cleaned_data.get("passcode") or ""
        errors = validate_passcode_complexity(passcode)
        if errors:
            self.error_code = self.error_code or "invalid_passcode"
            raise ValidationError(errors)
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

    def clean(self) -> dict[str, object]:
        cleaned_data = super().clean() or {}
        for field_name in ("office", "privacy_consent"):
            if field_name in self.errors and field_name in self.fields:
                self.fields[field_name].widget.attrs["aria-invalid"] = "true"
                self.fields[field_name].widget.attrs["aria-describedby"] = f"{field_name}_error"
        return cleaned_data


class ServiceRequestForm(forms.Form):
    """Validate requester New Request submission for Director triage (FR-058, FR-059, no unit field)."""

    job_type = forms.ChoiceField(
        choices=[("", "Optional: job type hint"), *ServiceRequest.JobType.choices],
        required=False,
        label="Job type hint (optional)",
    )
    work_category = forms.ChoiceField(
        choices=[("", "Optional: work category hint"), *ServiceRequest.WorkCategory.choices],
        required=False,
        label="Work category hint (optional)",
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
        error_messages={"max_length": OTHER_CATEGORY_TOO_LONG_MESSAGE},
    )
    details = forms.CharField(
        min_length=REQUEST_DETAILS_MIN_LENGTH,
        max_length=REQUEST_DETAILS_MAX_LENGTH,
        strip=True,
        required=True,
        label="Concern details",
        widget=forms.Textarea(
            attrs={
                "rows": 4,
                "minlength": REQUEST_DETAILS_MIN_LENGTH,
                "maxlength": REQUEST_DETAILS_MAX_LENGTH,
                "placeholder": "Describe the issue, exact location, and impact.",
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
        label="Room number / area",
        widget=forms.TextInput(
            attrs={"maxlength": ROOM_NUMBER_MAX_LENGTH, "placeholder": "e.g., 204 or Lab 3"}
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
        label="Requesting office",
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
    photo = forms.FileField(
        required=False,
        label="Supporting photo (optional)",
    )

    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self.fields["office"].queryset = list_available_offices()  # type: ignore[attr-defined]
        self.fields["building"].queryset = list_available_buildings()  # type: ignore[attr-defined]
        self.validated_photo: ValidatedPhoto | None = None

    def clean_photo(self) -> ValidatedPhoto | None:
        uploaded = self.cleaned_data.get("photo")
        if not uploaded:
            self.validated_photo = None
            return None
        try:
            validated = validate_photo_upload(uploaded)
        except PhotoValidationError as exc:
            raise ValidationError(exc.message, code=exc.error_code) from exc
        self.validated_photo = validated
        return validated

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
    """Validate mandatory 1-5 integer star rating and optional feedback (FR-083, DR-095)."""

    satisfaction_rating = forms.IntegerField(
        min_value=1,
        max_value=5,
        required=True,
        label="Star rating (1–5)",
        error_messages={
            "required": "Please select a star rating from 1 to 5.",
            "invalid": "Please select a star rating from 1 to 5.",
            "min_value": "Please select a star rating from 1 to 5.",
            "max_value": "Please select a star rating from 1 to 5.",
        },
    )
    feedback = forms.CharField(
        required=False,
        strip=True,
        max_length=500,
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
