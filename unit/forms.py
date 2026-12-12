"""Forms for Unit staff authentication and Service Request conversion."""

from django import forms

from core.models import Building, Office, ServiceRequest, Task, UserAccount

TASK_DESCRIPTION_MAX_LENGTH = 1000
TASK_MATERIALS_MAX_LENGTH = 500
TASK_COST_MAX = 10_000_000
CALLER_NAME_MAX_LENGTH = 100
ROOM_NUMBER_MAX_LENGTH = 20
OTHER_CATEGORY_TEXT_MAX_LENGTH = 100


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


class PhoneInEmergencyRequestForm(forms.Form):
    """Validate a phone-in emergency request encoded by the assigned Unit Secretary."""

    caller_name = forms.CharField(
        max_length=CALLER_NAME_MAX_LENGTH,
        required=False,
        strip=True,
        label="Caller name",
    )
    caller_department = forms.ModelChoiceField(
        queryset=Office.objects.order_by("name", "office_id"),
        required=True,
        empty_label="Select caller department",
        label="Caller department",
        error_messages={
            "required": "Please select the caller's department.",
            "invalid_choice": "Select a valid caller department.",
        },
    )
    requester = forms.ModelChoiceField(
        queryset=UserAccount.objects.none(),
        required=False,
        empty_label="No linked requester account",
        label="Registered requester (optional)",
    )
    job_type = forms.ChoiceField(
        choices=[("", "Select job type"), *ServiceRequest.JobType.choices],
        required=True,
        label="Job type",
    )
    work_category = forms.ChoiceField(
        choices=[("", "Select work category"), *ServiceRequest.WorkCategory.choices],
        required=True,
        label="Work category",
    )
    other_category_text = forms.CharField(
        max_length=OTHER_CATEGORY_TEXT_MAX_LENGTH,
        required=False,
        strip=True,
        label="Other category details",
    )
    details = forms.CharField(
        min_length=10,
        max_length=1000,
        required=True,
        strip=True,
        label="Concern details",
        widget=forms.Textarea(attrs={"rows": 4}),
    )
    building = forms.ModelChoiceField(
        queryset=Building.objects.order_by("name", "building_id"),
        required=True,
        empty_label="Select building",
        label="Building",
    )
    room_number = forms.CharField(
        max_length=ROOM_NUMBER_MAX_LENGTH,
        required=True,
        strip=True,
        label="Room number",
    )

    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self.fields["caller_department"].queryset = Office.objects.order_by(
            "name", "office_id"
        )  # type: ignore[attr-defined]
        self.fields["requester"].queryset = UserAccount.objects.filter(
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        ).order_by("full_name", "user_id")  # type: ignore[attr-defined]
        self.fields["building"].queryset = Building.objects.order_by(
            "name", "building_id"
        )  # type: ignore[attr-defined]

    def clean(self) -> dict[str, object]:
        cleaned_data = super().clean()
        if (
            cleaned_data.get("work_category") == ServiceRequest.WorkCategory.OTHERS
            and not cleaned_data.get("other_category_text")
        ):
            self.add_error(
                "other_category_text",
                "Please specify the work category when 'Others' is selected.",
            )
        return cleaned_data

    def apply_error_accessibility_attrs(self) -> None:
        """Associate each field error with its input for assistive technology."""
        for field_name in self.errors:
            if field_name in self.fields:
                field = self[field_name]
                self.fields[field_name].widget.attrs["aria-invalid"] = "true"
                self.fields[field_name].widget.attrs["aria-describedby"] = (
                    f"{field.id_for_label}_error"
                )


class TaskConversionForm(forms.Form):
    """Validate Unit staff inputs before converting a Service Request into a Task."""

    description = forms.CharField(
        max_length=TASK_DESCRIPTION_MAX_LENGTH,
        required=True,
        strip=True,
        widget=forms.Textarea(attrs={"rows": 5}),
    )
    urgency = forms.ChoiceField(choices=Task.Urgency.choices, required=True)
    cost_class = forms.ChoiceField(choices=Task.CostClass.choices, required=True)
    estimated_total_cost = forms.DecimalField(
        min_value=0,
        max_value=TASK_COST_MAX,
        max_digits=10,
        decimal_places=2,
        required=True,
    )
    materials = forms.CharField(
        max_length=TASK_MATERIALS_MAX_LENGTH,
        required=False,
        strip=True,
        widget=forms.Textarea(attrs={"rows": 3}),
    )
    planned_start = forms.DateField(
        required=True,
        widget=forms.DateInput(attrs={"type": "date"}),
    )
    planned_end = forms.DateField(
        required=True,
        widget=forms.DateInput(attrs={"type": "date"}),
    )

    def clean(self) -> dict[str, object]:
        cleaned_data = super().clean()
        planned_start = cleaned_data.get("planned_start")
        planned_end = cleaned_data.get("planned_end")
        if planned_start and planned_end and planned_end < planned_start:
            self.add_error(
                "planned_end",
                "Planned end cannot be before planned start.",
            )
        return cleaned_data


class TaskRescheduleForm(forms.Form):
    """Validate Unit staff inputs when changing a Task's planned dates (FR-006, FR-036)."""

    planned_start = forms.DateField(
        required=True,
        widget=forms.DateInput(attrs={"type": "date"}),
    )
    planned_end = forms.DateField(
        required=True,
        widget=forms.DateInput(attrs={"type": "date"}),
    )
    reason = forms.CharField(
        max_length=300,
        required=True,
        strip=True,
        label="Reason for date change",
        widget=forms.Textarea(attrs={"rows": 3}),
    )

    def clean(self) -> dict[str, object]:
        cleaned_data = super().clean()
        planned_start = cleaned_data.get("planned_start")
        planned_end = cleaned_data.get("planned_end")
        if planned_start and planned_end and planned_end < planned_start:
            self.add_error(
                "planned_end",
                "Planned end cannot be before planned start.",
            )
        return cleaned_data
