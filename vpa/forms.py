"""Forms for validating VPA HTTP boundary inputs."""

from django import forms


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
