"""Forms for the Unit Director interface (IF-011)."""

from django import forms


class DirectorLoginForm(forms.Form):
    """Validate Unit Director Employee ID and dynamic passcode submission (FR-047, DR-090)."""

    login_id = forms.CharField(
        max_length=20,
        strip=True,
        required=True,
        label="Employee ID",
    )
    passcode = forms.CharField(
        required=True,
        strip=False,
        label="Passcode",
        widget=forms.PasswordInput(render_value=False),
    )


class RequesterRejectionForm(forms.Form):
    """Validate Director requester rejection reason input (FR-054, DR-083)."""

    rejection_reason = forms.CharField(required=False, strip=True)
