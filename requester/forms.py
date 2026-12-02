"""Forms for validating Requester HTTP boundary inputs (IF-002, FR-011)."""

from django import forms
from django.core.exceptions import ValidationError

from core.models import UserAccount
from requester.services import (
    AFFILIATION_MAX_LENGTH,
    AFFILIATION_REQUIRED_MESSAGE,
    AFFILIATION_TOO_LONG_MESSAGE,
    DUPLICATE_FACULTY_ID_MESSAGE,
    FACULTY_ID_MAX_LENGTH,
    FACULTY_ID_REQUIRED_MESSAGE,
    FACULTY_ID_TOO_LONG_MESSAGE,
    FULL_NAME_MAX_LENGTH,
    FULL_NAME_REQUIRED_MESSAGE,
    FULL_NAME_TOO_LONG_MESSAGE,
    OFFICE_REQUIRED_MESSAGE,
    PASSCODE_LENGTH_MESSAGE,
    STUDENT_EXCLUDED_MESSAGE,
    RequesterRegistrationError,
    _get_requester_passcode_length,
    is_student_affiliation,
    list_available_offices,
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
        label="15-Character Passcode",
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
        label="Full Name",
        error_messages={
            "required": FULL_NAME_REQUIRED_MESSAGE,
            "max_length": FULL_NAME_TOO_LONG_MESSAGE,
        },
    )
    passcode = forms.CharField(
        required=True,
        strip=False,
        label="15-Character Passcode",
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
        required=False,
        label="I consent to the processing of my personal data under RA 10173 (Data Privacy Act of 2012).",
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
