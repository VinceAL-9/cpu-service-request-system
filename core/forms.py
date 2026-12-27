"""Shared Django forms for validating authentication inputs at the HTTP boundary."""

from django import forms


class LoginForm(forms.Form):
    """Validate login_id and passcode credentials for UserAccount authentication."""

    login_id = forms.CharField(
        max_length=20,
        strip=True,
        required=True,
    )
    passcode = forms.CharField(
        required=True,
        strip=False,
        widget=forms.PasswordInput,
    )


class PasscodeChangeForm(forms.Form):
    """Validate self-service passcode update inputs (FR-082, NFR-014)."""

    current_passcode = forms.CharField(
        required=False,
        strip=False,
        label="Current passcode",
        widget=forms.PasswordInput(render_value=False),
    )
    new_passcode = forms.CharField(
        required=False,
        strip=False,
        label="New passcode",
        widget=forms.PasswordInput(render_value=False),
    )
    confirm_passcode = forms.CharField(
        required=False,
        strip=False,
        label="Confirm new passcode",
        widget=forms.PasswordInput(render_value=False),
    )
