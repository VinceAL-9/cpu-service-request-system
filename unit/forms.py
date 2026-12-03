"""Forms for Unit Secretary and Supervisor authentication."""

from django import forms


class UnitStaffLoginForm(forms.Form):
    """Validate a Unit staff ID and passcode submission."""

    login_id = forms.CharField(
        max_length=20,
        strip=True,
        required=False,
        label="Supervisor ID",
    )
    passcode = forms.CharField(
        required=False,
        strip=False,
        label="15-character passcode",
        widget=forms.PasswordInput(render_value=False),
    )
