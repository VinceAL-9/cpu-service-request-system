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
