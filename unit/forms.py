"""Forms for Unit staff authentication, task conversion, escalation, scheduling, and execution (IF-013, SRS v3.1)."""

from decimal import Decimal

from django import forms

from core.models import Building, Office, PriorityLevel, ServiceRequest, UserAccount

TASK_DESCRIPTION_MAX_LENGTH = 1000


class UnitStaffLoginForm(forms.Form):
    """Validate Unit Secretary or Supervisor Employee ID and dynamic passcode submission (FR-061, DR-090)."""

    login_id = forms.CharField(
        max_length=20,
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


class TaskConversionForm(forms.Form):
    """Validate simplified task conversion inputs (FR-063, DR-097..DR-099, no cost/urgency/materials/overtime)."""

    description = forms.CharField(
        max_length=TASK_DESCRIPTION_MAX_LENGTH,
        required=True,
        strip=True,
        label="Work description",
        help_text="Summarize the concrete maintenance work to be performed (up to 1,000 characters).",
        error_messages={"required": "Please enter a brief description of the work to perform."},
        widget=forms.Textarea(
            attrs={
                "rows": 4,
                "maxlength": TASK_DESCRIPTION_MAX_LENGTH,
                "placeholder": "e.g., Replace damaged PVC elbow joint under sink #2.",
            }
        ),
    )
    priority_level = forms.ChoiceField(
        choices=PriorityLevel.choices,
        required=True,
        label="Layered SLA priority",
        help_text="Red (1–2 days), Orange (3–5 days), Yellow (6–10 days), Blue (Project).",
        error_messages={"required": "Please select a layered priority level."},
    )
    planned_start = forms.DateTimeField(
        required=True,
        input_formats=["%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"],
        label="Planned start (UTC+08:00)",
        help_text="Enter date and time in Philippine Standard Time (Asia/Manila).",
        error_messages={"required": "Please choose a planned start date and time."},
        widget=forms.DateTimeInput(attrs={"type": "datetime-local"}, format="%Y-%m-%dT%H:%M"),
    )
    planned_end = forms.DateTimeField(
        required=True,
        input_formats=["%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"],
        label="Planned end (UTC+08:00)",
        help_text="Must be on or after the planned start date and time.",
        error_messages={"required": "Please choose a planned end date and time."},
        widget=forms.DateTimeInput(attrs={"type": "datetime-local"}, format="%Y-%m-%dT%H:%M"),
    )

    def apply_error_accessibility_attrs(self) -> None:
        """Mark widgets with aria-invalid and aria-describedby when field errors exist (NFR-015)."""
        for field_name in self.errors:
            if field_name in self.fields:
                self.fields[field_name].widget.attrs["aria-invalid"] = "true"
                self.fields[field_name].widget.attrs["aria-describedby"] = f"id_{field_name}_error"

    def clean(self) -> dict[str, object]:
        cleaned_data = super().clean() or {}
        planned_start = cleaned_data.get("planned_start")
        planned_end = cleaned_data.get("planned_end")
        if planned_start and planned_end and planned_end < planned_start:
            self.add_error("planned_end", "Planned end cannot be before planned start.")
        self.apply_error_accessibility_attrs()
        return cleaned_data


class TaskEditForm(TaskConversionForm):
    """Validate in-place edits to a Pending task while preserving strict 1:1 Task.request (FR-086, BR-36)."""


class TaskRescheduleForm(forms.Form):
    """Validate task planned date-time changes (FR-072, DR-098, DR-099)."""

    planned_start = forms.DateTimeField(
        required=True,
        input_formats=["%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"],
        label="Planned start (UTC+08:00)",
        widget=forms.DateTimeInput(attrs={"type": "datetime-local"}, format="%Y-%m-%dT%H:%M"),
    )
    planned_end = forms.DateTimeField(
        required=True,
        input_formats=["%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"],
        label="Planned end (UTC+08:00)",
        widget=forms.DateTimeInput(attrs={"type": "datetime-local"}, format="%Y-%m-%dT%H:%M"),
    )
    reason = forms.CharField(
        max_length=300,
        required=True,
        strip=True,
        label="Reason for date change",
        error_messages={"required": "Please enter a reason for changing the planned dates."},
        widget=forms.Textarea(attrs={"rows": 3, "maxlength": 300}),
    )

    def apply_error_accessibility_attrs(self) -> None:
        """Mark widgets with aria-invalid and aria-describedby when field errors exist (NFR-015)."""
        for field_name in self.errors:
            if field_name in self.fields:
                self.fields[field_name].widget.attrs["aria-invalid"] = "true"
                self.fields[field_name].widget.attrs["aria-describedby"] = f"id_{field_name}_error"

    def clean(self) -> dict[str, object]:
        cleaned_data = super().clean() or {}
        planned_start = cleaned_data.get("planned_start")
        planned_end = cleaned_data.get("planned_end")
        if planned_start and planned_end and planned_end < planned_start:
            self.add_error("planned_end", "Planned end cannot be before planned start.")
        self.apply_error_accessibility_attrs()
        return cleaned_data


class TaskCrewAssignmentForm(forms.Form):
    """Validate crew selection and mandatory release reason for pull-out (FR-030, FR-084, FR-085)."""

    crew_id = forms.IntegerField(min_value=1, required=True, label="Crew member")
    release_reason = forms.CharField(
        required=False,
        strip=True,
        max_length=300,
        label="Release reason",
        widget=forms.Textarea(attrs={"rows": 3, "maxlength": 300}),
    )


class TaskStartForm(forms.Form):
    """Validate optional manual actual_start date-time when marking a task In Progress (FR-070)."""

    actual_start = forms.DateTimeField(
        required=False,
        input_formats=["%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"],
        label="Actual start (UTC+08:00)",
        widget=forms.DateTimeInput(attrs={"type": "datetime-local"}, format="%Y-%m-%dT%H:%M"),
    )


class TaskFinishForm(forms.Form):
    """Validate actual_finish date-time in Asia/Manila when marking a task Finished (FR-071, DR-101)."""

    actual_finish = forms.DateTimeField(
        required=False,
        input_formats=["%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"],
        label="Actual finish (UTC+08:00)",
        widget=forms.DateTimeInput(attrs={"type": "datetime-local"}, format="%Y-%m-%dT%H:%M"),
    )


class TaskPhase4TrackingForm(forms.Form):
    """Validate Phase 4 actualStart, actualFinish, actualDurationDays, and delayDays updates (FR-081, DR-100, DR-101)."""

    actual_start = forms.DateTimeField(
        required=False,
        input_formats=["%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"],
        label="Actual start (UTC+08:00)",
        help_text="Philippine Standard Time (Asia/Manila).",
        widget=forms.DateTimeInput(attrs={"type": "datetime-local"}, format="%Y-%m-%dT%H:%M"),
    )
    actual_finish = forms.DateTimeField(
        required=False,
        input_formats=["%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"],
        label="Actual finish (UTC+08:00)",
        help_text="Must be on or after the actual start date and time.",
        widget=forms.DateTimeInput(attrs={"type": "datetime-local"}, format="%Y-%m-%dT%H:%M"),
    )
    actual_duration_days = forms.DecimalField(
        required=False,
        min_value=Decimal("0.00"),
        max_digits=7,
        decimal_places=2,
        label="Actual duration in days (optional — leave blank to auto-calculate)",
        help_text="Calculated automatically as (actualFinish - actualStart) in days when left blank.",
    )
    delay_days = forms.IntegerField(
        required=False,
        min_value=0,
        label="Delay in days (optional — leave blank to auto-calculate)",
        help_text="Calculated automatically as max(0, actualFinish - targetCompletion) when left blank.",
    )
    reason = forms.CharField(
        max_length=300,
        required=False,
        strip=True,
        label="Confirmation / adjustment note (optional)",
        widget=forms.Textarea(attrs={"rows": 2, "maxlength": 300}),
    )

    def apply_error_accessibility_attrs(self) -> None:
        """Mark widgets with aria-invalid and aria-describedby when field errors exist (NFR-015)."""
        for field_name in self.errors:
            if field_name in self.fields:
                self.fields[field_name].widget.attrs["aria-invalid"] = "true"
                self.fields[field_name].widget.attrs["aria-describedby"] = f"id_{field_name}_error"

    def clean(self) -> dict[str, object]:
        cleaned_data = super().clean() or {}
        actual_start = cleaned_data.get("actual_start")
        actual_finish = cleaned_data.get("actual_finish")
        if actual_start and actual_finish and actual_finish < actual_start:
            self.add_error(
                "actual_finish",
                "Finish date and time cannot be before the start date and time.",
            )
        self.apply_error_accessibility_attrs()
        return cleaned_data


class PhoneEmergencyRequestForm(forms.Form):
    """Validate Unit Secretary inputs when encoding a phone-in emergency request (FR-043)."""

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
        error_messages={"required": "Please enter the caller's department."},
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
        choices=[("", "Optional: job type"), *ServiceRequest.JobType.choices],
        required=False,
        label="Job type (optional)",
    )
    work_category = forms.ChoiceField(
        choices=[("", "Optional: work category"), *ServiceRequest.WorkCategory.choices],
        required=False,
        label="Work category (optional)",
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
        ).order_by("family_name", "given_name", "user_id")

    def apply_error_accessibility_attrs(self) -> None:
        """Mark widgets with aria-invalid and aria-describedby when field errors exist."""
        for field_name in self.errors:
            if field_name in self.fields:
                self.fields[field_name].widget.attrs["aria-invalid"] = "true"
                self.fields[field_name].widget.attrs["aria-describedby"] = f"id_{field_name}_error"

    def clean(self) -> dict[str, object]:
        cleaned_data = super().clean() or {}
        if (
            cleaned_data.get("work_category") == ServiceRequest.WorkCategory.OTHERS
            and not cleaned_data.get("other_category_text")
        ):
            self.add_error("other_category_text", "Please specify the work category.")
        self.apply_error_accessibility_attrs()
        return cleaned_data


class TaskPriorityOverrideForm(forms.Form):
    """Validate manual layered SLA priority override (FR-074, DR-097)."""

    priority_level = forms.ChoiceField(
        choices=PriorityLevel.choices,
        required=True,
        label="Layered SLA priority",
        error_messages={
            "required": "Please select a valid layered priority level.",
            "invalid_choice": "Please select a valid layered priority level.",
        },
    )
    reason = forms.CharField(
        max_length=300,
        required=False,
        strip=True,
        label="Reason for override (optional)",
        widget=forms.Textarea(attrs={"rows": 2, "maxlength": 300}),
        error_messages={"max_length": "Reason must be at most 300 characters."},
    )

    def apply_error_accessibility_attrs(self) -> None:
        """Mark widgets with aria-invalid and aria-describedby when field errors exist (NFR-015)."""
        for field_name in self.errors:
            if field_name in self.fields:
                self.fields[field_name].widget.attrs["aria-invalid"] = "true"
                self.fields[field_name].widget.attrs["aria-describedby"] = f"id_{field_name}_error"

    def clean(self) -> dict[str, object]:
        cleaned_data = super().clean() or {}
        self.apply_error_accessibility_attrs()
        return cleaned_data


class TaskEscalationForm(forms.Form):
    """Validate manual task escalation reason to the Unit Director (FR-064, DR-111)."""

    escalation_reason = forms.CharField(
        max_length=500,
        required=True,
        strip=True,
        label="Reason for escalating to Unit Director",
        help_text="Explain why supervisory approval from the Unit Director is required (1–500 characters).",
        error_messages={
            "required": "Please enter a reason for escalating this task.",
            "max_length": "Escalation reason must be at most 500 characters.",
        },
        widget=forms.Textarea(
            attrs={
                "rows": 3,
                "maxlength": 500,
                "placeholder": "e.g., Requires 2-hour power shutdown across adjacent lecture rooms.",
            }
        ),
    )

    def apply_error_accessibility_attrs(self) -> None:
        """Mark widgets with aria-invalid and aria-describedby when field errors exist (NFR-015)."""
        for field_name in self.errors:
            if field_name in self.fields:
                self.fields[field_name].widget.attrs["aria-invalid"] = "true"
                self.fields[field_name].widget.attrs["aria-describedby"] = f"id_{field_name}_error"

    def clean(self) -> dict[str, object]:
        cleaned_data = super().clean() or {}
        self.apply_error_accessibility_attrs()
        return cleaned_data
