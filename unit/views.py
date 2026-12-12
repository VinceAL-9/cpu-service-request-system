"""HTTP views for the Unit Secretary/Supervisor user-class application (IF-002)."""

from django.contrib import messages
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.utils.cache import add_never_cache_headers
from django.views.decorators.http import require_GET, require_http_methods

from core.auth import (
    ACCESS_DENIED_MESSAGE,
    authenticate_unit_staff,
    login_user,
    record_denied_access,
    role_required,
)
from core.models import Notification, Task, UserAccount
from core.responses import plain_text_response
from unit.services import (
    PhoneInEmergencyRequestError,
    TaskBudgetForwardingError,
    TaskOvertimeEscalationError,
    TaskPriorityError,
    TaskRecordingError,
    TaskRescheduleError,
    UnitServiceRequestAccessError,
    UnitServiceRequestNotFoundError,
    UnitTaskAccessError,
    UnitTaskNotFoundError,
    get_assigned_unit,
    get_unit_service_request,
    get_unit_task,
    group_unit_tasks,
    encode_phone_in_emergency_request,
    list_unit_incoming_requests,
    list_unit_service_requests,
    list_unit_tasks,
    record_task_for_request,
    reschedule_task_dates,
)
from unit.forms import (
    PhoneInEmergencyRequestForm,
    TaskConversionForm,
    TaskRescheduleForm,
    UnitStaffLoginForm,
)


@require_http_methods(["GET", "POST"])
def unit_login_view(request: HttpRequest) -> HttpResponse:
    """Authenticate a unit-linked Unit Secretary or Supervisor."""
    existing_user: UserAccount | None = getattr(request, "user_account", None)
    if existing_user is not None:
        if existing_user.role == UserAccount.Role.UNIT_STAFF:
            return redirect("unit:dashboard")
        record_denied_access(
            user=existing_user,
            path=request.path,
            method=request.method or "GET",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    if request.method == "GET":
        response = render(
            request,
            "unit/login.html",
            {"form": UnitStaffLoginForm(), "error_message": ""},
            status=200,
        )
        add_never_cache_headers(response)
        return response

    form = UnitStaffLoginForm(request.POST)
    if form.is_valid():
        login_id = form.cleaned_data["login_id"]
        passcode = form.cleaned_data["passcode"]
    else:
        login_id = request.POST.get("login_id", "")
        passcode = request.POST.get("passcode", "")
    result = authenticate_unit_staff(
        login_id=login_id,
        passcode=passcode,
        path=request.path,
    )
    if result.authenticated and result.user is not None:
        login_user(request, result.user)
        messages.success(request, "Signed in successfully.")
        return redirect("unit:dashboard")

    status_code = 429 if result.error_code == "cooldown_active" else 401
    response = render(
        request,
        "unit/login.html",
        {
            "form": form,
            "error_message": result.message,
        },
        status=status_code,
    )
    if result.cooldown_remaining_seconds > 0:
        response["Retry-After"] = str(result.cooldown_remaining_seconds)
    add_never_cache_headers(response)
    return response


@require_GET
@role_required(UserAccount.Role.UNIT_STAFF)
def unit_dashboard_view(request: HttpRequest) -> HttpResponse:
    """IF-002 / FR-023 / FR-037: incoming requests and current tasks grouped by status."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    unit = get_assigned_unit(user)
    tasks = list(list_unit_tasks(user))  # evaluated once (NFR-001)
    request_groups = list_unit_incoming_requests(user)
    service_requests = list_unit_service_requests(user)
    response = render(
        request,
        "unit/dashboard.html",
        {
            "interface_id": "IF-002",
            "user_account": user,
            "unit": unit,
            "tasks": tasks,
            "task_groups": group_unit_tasks(tasks),
            "request_groups": request_groups,
            "request_count": sum(len(group["requests"]) for group in request_groups),
            "service_requests": service_requests,
            "notifications": Notification.objects.filter(user=user).order_by("-created_at", "-notification_id")[:20],
        },
        status=200,
    )
    add_never_cache_headers(response)
    return response


def _render_phone_request_page(
    request: HttpRequest,
    *,
    form: PhoneInEmergencyRequestForm,
    error_message: str = "",
    status: int = 200,
) -> HttpResponse:
    response = render(
        request,
        "unit/phone_request_create.html",
        {
            "interface_id": "IF-002",
            "user_account": request.user_account,  # type: ignore[attr-defined]
            "form": form,
            "error_message": error_message,
        },
        status=status,
    )
    add_never_cache_headers(response)
    return response


@require_http_methods(["GET", "POST"])
@role_required(UserAccount.Role.UNIT_STAFF)
def phone_emergency_request_create_view(request: HttpRequest) -> HttpResponse:
    """Encode an emergency service request received by phone."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    unit = get_assigned_unit(user)
    if unit is None or unit.secretary_id != user.user_id:
        record_denied_access(
            user=user,
            path=request.path,
            method=request.method or "GET",
            reason="Phone-in emergency request encoding is restricted to the assigned Unit Secretary.",
        )
        return plain_text_response(
            "Only the assigned Unit Secretary may encode phone-in emergency requests.",
            status=403,
            never_cache=True,
        )

    if request.method == "GET":
        return _render_phone_request_page(
            request,
            form=PhoneInEmergencyRequestForm(),
        )

    form = PhoneInEmergencyRequestForm(request.POST)
    if not form.is_valid():
        form.apply_error_accessibility_attrs()
        return _render_phone_request_page(
            request,
            form=form,
            error_message="Please correct the highlighted fields.",
            status=400,
        )

    try:
        service_request = encode_phone_in_emergency_request(
            actor=user,
            caller_name=form.cleaned_data["caller_name"],
            caller_department=form.cleaned_data["caller_department"],
            requester=form.cleaned_data["requester"],
            job_type=form.cleaned_data["job_type"],
            work_category=form.cleaned_data["work_category"],
            other_category_text=form.cleaned_data["other_category_text"],
            details=form.cleaned_data["details"],
            building=form.cleaned_data["building"],
            room_number=form.cleaned_data["room_number"],
        )
    except PhoneInEmergencyRequestError as exc:
        for field_name, message in exc.field_errors.items():
            form.add_error(field_name if field_name in form.fields else None, message)
        form.apply_error_accessibility_attrs()
        if exc.error_code == "forbidden":
            record_denied_access(
                user=user,
                path=request.path,
                method=request.method or "POST",
                reason=exc.message,
            )
            return plain_text_response(exc.message, status=403, never_cache=True)
        status_code = 500 if exc.error_code == "save_failed" else 400
        return _render_phone_request_page(
            request,
            form=form,
            error_message=exc.message,
            status=status_code,
        )

    messages.success(
        request,
        f"Emergency phone request {service_request.request_number} was encoded successfully.",
    )
    return redirect("unit:dashboard")


def _render_task_conversion_page(
    request: HttpRequest,
    *,
    service_request: object,
    form: TaskConversionForm,
    error_message: str = "",
    status: int = 200,
) -> HttpResponse:
    """Render the Unit staff Task conversion page with consistent cache headers."""
    response = render(
        request,
        "unit/task_convert.html",
        {
            "interface_id": "IF-002",
            "user_account": request.user_account,  # type: ignore[attr-defined]
            "service_request": service_request,
            "form": form,
            "error_message": error_message,
        },
        status=status,
    )
    add_never_cache_headers(response)
    return response


@require_http_methods(["GET", "POST"])
@role_required(UserAccount.Role.UNIT_STAFF)
def task_conversion_view(request: HttpRequest, request_id: int) -> HttpResponse:
    """Display and process conversion of an owned submitted request into a Task."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    try:
        service_request = get_unit_service_request(user, request_id)
    except UnitServiceRequestNotFoundError:
        return plain_text_response("Service request not found.", status=404, never_cache=True)
    except UnitServiceRequestAccessError:
        record_denied_access(
            user=user,
            path=request.path,
            method=request.method or "GET",
            reason=f"Cross-unit service request access denied for request_id={request_id}",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    if request.method == "GET":
        return _render_task_conversion_page(
            request,
            service_request=service_request,
            form=TaskConversionForm(),
        )

    form = TaskConversionForm(request.POST)
    if not form.is_valid():
        return _render_task_conversion_page(
            request,
            service_request=service_request,
            form=form,
            error_message="Please correct the highlighted fields.",
            status=400,
        )

    try:
        task = record_task_for_request(
            actor=user,
            service_request=service_request,
            description=form.cleaned_data["description"],
            urgency=form.cleaned_data["urgency"],
            cost_class=form.cleaned_data["cost_class"],
            estimated_total_cost=form.cleaned_data["estimated_total_cost"],
            planned_start=form.cleaned_data["planned_start"],
            planned_end=form.cleaned_data["planned_end"],
            materials=form.cleaned_data.get("materials", ""),
        )
    except TaskPriorityError as exc:
        for field_name, message in exc.field_errors.items():
            form.add_error(field_name, message)
        return _render_task_conversion_page(
            request,
            service_request=service_request,
            form=form,
            error_message=exc.message,
            status=400,
        )
    except TaskRecordingError as exc:
        for field_name, message in exc.field_errors.items():
            form.add_error(field_name, message)
        status_code = 409 if exc.error_code in {"duplicate_task", "invalid_request_status"} else 400
        if exc.error_code == "save_failed":
            status_code = 500
        return _render_task_conversion_page(
            request,
            service_request=service_request,
            form=form,
            error_message=exc.message,
            status=status_code,
        )
    except (TaskBudgetForwardingError, TaskOvertimeEscalationError) as exc:
        return _render_task_conversion_page(
            request,
            service_request=service_request,
            form=form,
            error_message=exc.message,
            status=500,
        )

    if (
        task.status == Task.Status.AWAITING_APPROVAL
        and task.overtime_status == Task.OvertimeStatus.AWAITING_VPA
    ):
        messages.warning(
            request,
            f"Task #{task.task_id} was created and sent to the VPA for budget and weekend overtime approval.",
        )
    elif task.status == Task.Status.AWAITING_APPROVAL:
        messages.warning(
            request,
            f"Task #{task.task_id} was created and sent to the VPA for budget approval.",
        )
    elif task.overtime_status == Task.OvertimeStatus.AWAITING_VPA:
        messages.warning(
            request,
            f"Task #{task.task_id} was created and escalated to the VPA for weekend overtime approval.",
        )
    else:
        messages.success(request, f"Task #{task.task_id} created successfully.")
    return redirect("unit:dashboard")


def _render_task_reschedule_page(
    request: HttpRequest,
    *,
    task: Task,
    form: TaskRescheduleForm,
    error_message: str = "",
    status: int = 200,
) -> HttpResponse:
    """Render the Unit staff Task reschedule page with consistent cache headers."""
    response = render(
        request,
        "unit/task_reschedule.html",
        {
            "interface_id": "IF-002",
            "user_account": request.user_account,  # type: ignore[attr-defined]
            "task": task,
            "form": form,
            "error_message": error_message,
        },
        status=status,
    )
    add_never_cache_headers(response)
    return response


@require_http_methods(["GET", "POST"])
@role_required(UserAccount.Role.UNIT_STAFF)
def task_reschedule_view(request: HttpRequest, task_id: int) -> HttpResponse:
    """Display and process rescheduling of a unit's Task dates (FR-006, FR-036)."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    try:
        task = get_unit_task(user, task_id)
    except UnitTaskNotFoundError:
        return plain_text_response("Task not found.", status=404, never_cache=True)
    except UnitTaskAccessError:
        record_denied_access(
            user=user,
            path=request.path,
            method=request.method or "GET",
            reason=f"Cross-unit task access denied for task_id={task_id}",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    if request.method == "GET":
        form = TaskRescheduleForm(
            initial={
                "planned_start": task.planned_start,
                "planned_end": task.planned_end,
            }
        )
        return _render_task_reschedule_page(request, task=task, form=form)

    form = TaskRescheduleForm(request.POST)
    if not form.is_valid():
        return _render_task_reschedule_page(
            request,
            task=task,
            form=form,
            error_message="Please correct the highlighted fields.",
            status=400,
        )

    previous_overtime_status = task.overtime_status
    try:
        updated_task = reschedule_task_dates(
            actor=user,
            task=task,
            planned_start=form.cleaned_data["planned_start"],
            planned_end=form.cleaned_data["planned_end"],
            reason=form.cleaned_data["reason"],
        )
    except TaskRescheduleError as exc:
        for field_name, message in exc.field_errors.items():
            form.add_error(field_name, message)
        status_code = 409 if exc.error_code == "invalid_task_status" else 400
        if exc.error_code == "save_failed":
            status_code = 500
        return _render_task_reschedule_page(
            request,
            task=task,
            form=form,
            error_message=exc.message,
            status=status_code,
        )
    except TaskOvertimeEscalationError as exc:
        return _render_task_reschedule_page(
            request,
            task=task,
            form=form,
            error_message=exc.message,
            status=500,
        )

    if (
        previous_overtime_status != Task.OvertimeStatus.AWAITING_VPA
        and updated_task.overtime_status == Task.OvertimeStatus.AWAITING_VPA
    ):
        messages.warning(
            request,
            f"Task #{updated_task.task_id} rescheduled to a weekend and escalated to the VPA for overtime approval.",
        )
    elif (
        previous_overtime_status == Task.OvertimeStatus.AWAITING_VPA
        and updated_task.overtime_status == Task.OvertimeStatus.NOT_NEEDED
    ):
        messages.success(
            request,
            f"Task #{updated_task.task_id} rescheduled to a weekday; weekend overtime request cancelled.",
        )
    else:
        messages.success(
            request,
            f"Task #{updated_task.task_id} dates updated successfully.",
        )
    return redirect("unit:dashboard")
