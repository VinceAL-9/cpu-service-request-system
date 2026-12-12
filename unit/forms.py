"""Forms for Unit staff authentication and Service Request conversion."""

from django import forms

from core.models import Building, Office, ServiceRequest, Task, UserAccount

TASK_DESCRIPTION_MAX_LENGTH = 1000
TASK_MATERIALS_MAX_LENGTH = 500
TASK_COST_MAX = 10_000_000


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


class TaskConversionForm(forms.Form):
    """Validate Unit staff inputs before converting a Service Request into a Task (FR-024, NFR-006)."""

    description = forms.CharField(
        max_length=TASK_DESCRIPTION_MAX_LENGTH,
        required=True,
        strip=True,
        label="Work description",
        help_text="Summarize the concrete maintenance work to be performed (up to 1,000 characters).",
        error_messages={
            "required": "Please enter a brief description of the work to perform.",
        },
        widget=forms.Textarea(
            attrs={
                "rows": 4,
                "maxlength": TASK_DESCRIPTION_MAX_LENGTH,
                "placeholder": "e.g., Replace damaged PVC elbow joint under sink #2.",
            }
        ),
    )
    urgency = forms.ChoiceField(
        choices=Task.Urgency.choices,
        required=True,
        label="Urgency",
        help_text="Urgent tasks receive Priority 3 or 4; Not Urgent tasks receive Priority 1 or 2.",
        error_messages={"required": "Please select an urgency level."},
    )
    cost_class = forms.ChoiceField(
        choices=Task.CostClass.choices,
        required=True,
        label="Cost class",
        help_text="Combined with Urgency to calculate the automatic priority level (1–4).",
        error_messages={"required": "Please select a cost class."},
    )
    estimated_total_cost = forms.DecimalField(
        min_value=0,
        max_value=TASK_COST_MAX,
        max_digits=10,
        decimal_places=2,
        required=True,
        label="Estimated total cost (PHP)",
        help_text="Enter 0.00 if no material cost. Tasks over the unit budget limit forward to the VPA automatically.",
        error_messages={
            "required": "Please enter the estimated total cost (use 0.00 if none).",
            "invalid": "Enter a valid peso amount (e.g., 1500.00).",
        },
        widget=forms.NumberInput(
            attrs={
                "step": "0.01",
                "min": "0",
                "inputmode": "decimal",
                "placeholder": "0.00",
            }
        ),
    )
    materials = forms.CharField(
        max_length=TASK_MATERIALS_MAX_LENGTH,
        required=False,
        strip=True,
        label="Materials needed (optional)",
        help_text="Optional list of parts or supplies needed (up to 500 characters).",
        widget=forms.Textarea(
            attrs={
                "rows": 3,
                "maxlength": TASK_MATERIALS_MAX_LENGTH,
                "placeholder": "e.g., 2x 1-inch PVC elbows, Teflon tape",
            }
        ),
    )
    planned_start = forms.DateField(
        required=True,
        label="Planned start date",
        help_text="Weekend start dates automatically request VPA overtime approval.",
        error_messages={"required": "Please choose a planned start date."},
        widget=forms.DateInput(attrs={"type": "date"}),
    )
    planned_end = forms.DateField(
        required=True,
        label="Planned end date",
        help_text="Must be on or after the planned start date.",
        error_messages={"required": "Please choose a planned end date."},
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
        error_messages={
            "required": "Please enter a reason for changing the planned dates.",
        },
        widget=forms.Textarea(attrs={"rows": 3, "maxlength": 300}),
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


class TaskCrewAssignmentForm(forms.Form):
    """Validate Unit staff crew selection and optional release reason for task assignment (FR-030, FR-031)."""

    crew_id = forms.IntegerField(
        min_value=1,
        required=True,
        label="Crew member",
    )
    release_reason = forms.CharField(
        required=False,
        strip=True,
        label="Release reason",
        widget=forms.Textarea(attrs={"rows": 3, "maxlength": 300}),
    )


class TaskFinishForm(forms.Form):
    """Validate optional actualFinish date (YYYY-MM-DD, DR-047) when marking a task Finished (FR-035)."""

    actual_finish = forms.DateField(
        required=False,
        input_formats=["%Y-%m-%d"],
        label="Actual finish date",
    )


class PhoneEmergencyRequestForm(forms.Form):
    """Validate Unit Secretary inputs when encoding a phone-in emergency request (UC-02, BR-012, DR-026..DR-028, DR-065, DR-084)."""

    caller_name = forms.CharField(
        max_length=100,
        required=False,
        strip=True,
        label="Caller name (optional)",
    )
    caller_department = forms.CharField(
        max_length=100,
        required=True,
        strip=True,
        label="Caller department",
        error_messages={
            "required": "Please enter the caller's department.",
        },
    )
    requester_id = forms.ModelChoiceField(
        queryset=UserAccount.objects.none(),
        required=False,
        empty_label="None (not linked to a registered requester)",
        label="Linked requester account (optional)",
    )
    office_id = forms.ModelChoiceField(
        queryset=Office.objects.none(),
        required=True,
        label="Office",
    )
    building_id = forms.ModelChoiceField(
        queryset=Building.objects.none(),
        required=True,
        label="Building",
    )
    room_number = forms.CharField(
        max_length=20,
        required=True,
        strip=True,
        label="Room number",
    )
    job_type = forms.ChoiceField(
        choices=ServiceRequest.JobType.choices,
        required=True,
        label="Job type",
    )
    work_category = forms.ChoiceField(
        choices=ServiceRequest.WorkCategory.choices,
        required=True,
        label="Work category",
    )
    other_category_text = forms.CharField(
        max_length=100,
        required=False,
        strip=True,
        label="Other category (if Others)",
    )
    details = forms.CharField(
        min_length=10,
        max_length=1000,
        required=True,
        strip=True,
        label="Concern details",
        widget=forms.Textarea(attrs={"rows": 4}),
    )

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.fields["office_id"].queryset = Office.objects.order_by("name")
        self.fields["building_id"].queryset = Building.objects.order_by("name")
        self.fields["requester_id"].queryset = UserAccount.objects.filter(
            role=UserAccount.Role.REQUESTER,
            account_status=UserAccount.AccountStatus.ACTIVE,
            is_active=True,
        ).order_by("full_name")

    def clean(self) -> dict[str, object]:
        cleaned_data = super().clean()
        if (
            cleaned_data.get("work_category") == ServiceRequest.WorkCategory.OTHERS
            and not cleaned_data.get("other_category_text")
        ):
            self.add_error("other_category_text", "Please specify the work category.")
        return cleaned_data


class TaskPriorityOverrideForm(forms.Form):
    """Validate Unit staff inputs for manually overriding a task's priority level 1–4 (FR-044, BR-007, CR-040)."""

    priority_level = forms.IntegerField(
        min_value=1,
        max_value=4,
        required=True,
        label="Priority level (1–4)",
    )
    reason = forms.CharField(
        max_length=300,
        required=False,
        strip=True,
        label="Reason for override (optional)",
        widget=forms.Textarea(attrs={"rows": 2, "maxlength": 300}),
    )
