"""Forms for Unit staff authentication and Service Request conversion."""

from django import forms

from core.models import Task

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
