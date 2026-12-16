"""HTTP views for the Unit Secretary/Supervisor user-class application (IF-002)."""

from django.contrib import messages
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.utils.cache import add_never_cache_headers
from django.views.decorators.http import require_GET, require_POST, require_http_methods
from django.views.decorators.vary import vary_on_headers

from core.auth import (
    ACCESS_DENIED_MESSAGE,
    authenticate_unit_staff,
    login_user,
    record_denied_access,
    role_required,
)
from core.models import Notification, Task, UserAccount
from core.responses import is_htmx, plain_text_response
from unit.services import (
    CrewAssignmentError,
    PhoneRequestEncodingError,
    TaskBudgetForwardingError,
    TaskFinishError,
    TaskOvertimeEscalationError,
    TaskPriorityError,
    TaskPriorityOverrideError,
    TaskRecordingError,
    TaskRescheduleError,
    TaskStartError,
    UnitServiceRequestAccessError,
    UnitServiceRequestNotFoundError,
    UnitTaskAccessError,
    UnitTaskNotFoundError,
    assign_available_crew_to_task,
    encode_phone_emergency_request,
    get_assigned_unit,
    get_unit_service_request,
    get_unit_task,
    group_unit_tasks,
    list_active_task_assignments,
    list_available_unit_crew,
    list_reassignable_unit_crew,
    list_unit_incoming_requests,
    list_unit_service_requests,
    list_unit_tasks,
    mark_task_finished,
    mark_task_started,
    override_task_priority,
    record_task_for_request,
    reschedule_task_dates,
)
from unit.forms import (
    PhoneEmergencyRequestForm,
    TaskConversionForm,
    TaskCrewAssignmentForm,
    TaskFinishForm,
    TaskPriorityOverrideForm,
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


def _unit_tasks_partial_context(
    user: UserAccount,
    *,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, object]:
    """Build context for the Unit dashboard prioritized tasks partial."""
    unit = get_assigned_unit(user)
    tasks = list(list_unit_tasks(user, limit=limit, offset=offset))
    return {
        "unit": unit,
        "tasks": tasks,
        "task_groups": group_unit_tasks(tasks),
        "today": timezone.localdate(),
    }


@require_GET
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.UNIT_STAFF)
def unit_dashboard_view(request: HttpRequest) -> HttpResponse:
    """IF-002 / FR-023 / FR-037 / NFR-001: incoming requests and current tasks grouped by status with bounded pagination."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    try:
        limit = max(1, min(int(request.GET.get("limit", 50)), 100))
    except (TypeError, ValueError):
        limit = 50
    try:
        offset = max(0, int(request.GET.get("offset", 0)))
    except (TypeError, ValueError):
        offset = 0

    task_ctx = _unit_tasks_partial_context(user, limit=limit, offset=offset)
    request_groups = list_unit_incoming_requests(user, limit=limit, offset=offset)
    response = render(
        request,
        "unit/dashboard.html",
        {
            "interface_id": "IF-002",
            "user_account": user,
            **task_ctx,
            "request_groups": request_groups,
            "request_count": sum(len(group["requests"]) for group in request_groups),
            "page_limit": limit,
            "page_offset": offset,
            "notifications": Notification.objects.filter(user=user).order_by("-created_at", "-notification_id")[:20],
        },
        status=200,
    )
    add_never_cache_headers(response)
    return response


def _render_task_conversion_page(
    request: HttpRequest,
    *,
    service_request: object,
    form: TaskConversionForm,
    error_message: str = "",
    status: int = 200,
) -> HttpResponse:
    """Render the Unit staff Task conversion page with consistent cache headers."""
    unit_obj = getattr(service_request, "unit", None)
    unit_budget_limit = float(unit_obj.budget_limit) if unit_obj is not None else None
    response = render(
        request,
        "unit/task_convert.html",
        {
            "interface_id": "IF-002",
            "user_account": request.user_account,  # type: ignore[attr-defined]
            "service_request": service_request,
            "unit_budget_limit": unit_budget_limit,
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


def _render_task_assign_page(
    request: HttpRequest,
    *,
    user: UserAccount,
    task: Task,
    error_message: str = "",
    release_reason_value: str = "",
    selected_crew_id: int | None = None,
    oob_toast_message: str = "",
    oob_toast_level: str = "success",
    status: int = 200,
) -> HttpResponse:
    template_name = (
        "unit/partials/_assignment_panels.html"
        if is_htmx(request)
        else "unit/task_assign.html"
    )
    response = render(
        request,
        template_name,
        {
            "interface_id": "IF-002",
            "user_account": user,
            "task": task,
            "available_crew": list(list_available_unit_crew(user)),
            "reassignable_assignments": list(list_reassignable_unit_crew(user, task)),
            "active_assignments": list(list_active_task_assignments(task)),
            "error_message": error_message,
            "release_reason_value": release_reason_value,
            "selected_crew_id": selected_crew_id,
            "oob_toast_message": oob_toast_message,
            "oob_toast_level": oob_toast_level,
        },
        status=status,
    )
    add_never_cache_headers(response)
    return response


@require_http_methods(["GET", "POST"])
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.UNIT_STAFF)
def task_assign_crew_view(request: HttpRequest, task_id: int) -> HttpResponse:
    """IF-002 / UC-05 / FR-030 / FR-031 / FR-032 / CR-036: Assign AVAILABLE crew or pull OCCUPIED crew onto a strictly higher-priority task."""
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
            reason=f"Cross-unit task assignment access denied for task_id={task_id}",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    if request.method == "GET":
        return _render_task_assign_page(request, user=user, task=task)

    form = TaskCrewAssignmentForm(request.POST)
    if not form.is_valid():
        return _render_task_assign_page(
            request,
            user=user,
            task=task,
            error_message="Please select a valid crew member to assign.",
            release_reason_value=request.POST.get("release_reason", ""),
            status=400,
        )

    try:
        assignment = assign_available_crew_to_task(
            actor=user,
            task=task,
            crew_id=form.cleaned_data["crew_id"],
            release_reason=form.cleaned_data.get("release_reason", ""),
        )
    except PermissionError:
        record_denied_access(
            user=user,
            path=request.path,
            method="POST",
            reason=f"Cross-unit crew assignment denied for task_id={task_id}",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)
    except CrewAssignmentError as exc:
        status_map = {
            "release_reason_required": 400,
            "release_reason_too_long": 400,
            "task_not_found": 404,
            "crew_not_found": 404,
            "task_finished": 409,
            "invalid_task_status": 409,
            "already_assigned": 409,
            "crew_unavailable": 409,
            "crew_not_available": 409,
            "equal_or_higher_priority": 409,
            "save_failed": 500,
        }
        return _render_task_assign_page(
            request,
            user=user,
            task=task,
            error_message=exc.message,
            release_reason_value=request.POST.get("release_reason", ""),
            selected_crew_id=form.cleaned_data["crew_id"],
            status=status_map.get(exc.error_code, 500),
        )

    success_msg = f"Assigned {assignment.crew.full_name} to Task #{task.task_id}."
    if is_htmx(request):
        return _render_task_assign_page(
            request,
            user=user,
            task=task,
            oob_toast_message=success_msg,
            oob_toast_level="success",
            status=200,
        )

    messages.success(request, success_msg)
    return redirect("unit:task_assign_crew", task_id=task.task_id)


@require_POST
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.UNIT_STAFF)
def task_finish_view(request: HttpRequest, task_id: int) -> HttpResponse:
    """IF-002 / FR-035 / FR-033: Mark a task Finished and release assigned OCCUPIED crew to AVAILABLE."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    try:
        task = get_unit_task(user, task_id)
    except UnitTaskNotFoundError:
        return plain_text_response("Task not found.", status=404, never_cache=True)
    except UnitTaskAccessError:
        record_denied_access(
            user=user,
            path=request.path,
            method="POST",
            reason=f"Cross-unit task finish access denied for task_id={task_id}",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    form = TaskFinishForm(request.POST)
    if not form.is_valid():
        err_msg = "Please enter a valid finish date (YYYY-MM-DD)."
        if is_htmx(request):
            response = render(
                request,
                "unit/partials/_prioritized_tasks.html",
                {
                    **_unit_tasks_partial_context(user),
                    "task_action_error": err_msg,
                    "oob_toast_message": err_msg,
                    "oob_toast_level": "error",
                },
                status=400,
            )
            add_never_cache_headers(response)
            return response
        return plain_text_response(err_msg, status=400, never_cache=True)

    try:
        mark_task_finished(
            actor=user,
            task=task,
            actual_finish=form.cleaned_data.get("actual_finish"),
        )
    except PermissionError:
        record_denied_access(
            user=user,
            path=request.path,
            method="POST",
            reason=f"Cross-unit task finish denied for task_id={task_id}",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)
    except TaskFinishError as exc:
        status_map = {
            "finish_before_start": 400,
            "finish_in_future": 400,
            "task_not_found": 404,
            "invalid_task_status": 409,
            "save_failed": 500,
        }
        status_code = status_map.get(exc.error_code, 500)
        if is_htmx(request):
            response = render(
                request,
                "unit/partials/_prioritized_tasks.html",
                {
                    **_unit_tasks_partial_context(user),
                    "task_action_error": exc.message,
                    "oob_toast_message": exc.message,
                    "oob_toast_level": "error",
                },
                status=status_code,
            )
            add_never_cache_headers(response)
            return response
        return plain_text_response(
            exc.message,
            status=status_code,
            never_cache=True,
        )

    success_msg = f"Task #{task.task_id} marked as Finished."
    if is_htmx(request):
        response = render(
            request,
            "unit/partials/_prioritized_tasks.html",
            {
                **_unit_tasks_partial_context(user),
                "oob_toast_message": success_msg,
                "oob_toast_level": "success",
            },
            status=200,
        )
        add_never_cache_headers(response)
        return response

    messages.success(request, success_msg)
    return redirect("unit:dashboard")


@require_POST
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.UNIT_STAFF)
def task_start_view(request: HttpRequest, task_id: int) -> HttpResponse:
    """IF-002 / FR-034 / BR-015: Mark a Pending task as In Progress and record actualStart."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    try:
        task = get_unit_task(user, task_id)
    except UnitTaskNotFoundError:
        return plain_text_response("Task not found.", status=404, never_cache=True)
    except UnitTaskAccessError:
        record_denied_access(
            user=user,
            path=request.path,
            method="POST",
            reason=f"Cross-unit task start access denied for task_id={task_id}",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    try:
        started_task = mark_task_started(actor=user, task=task)
    except PermissionError:
        record_denied_access(
            user=user,
            path=request.path,
            method="POST",
            reason=f"Cross-unit task start denied for task_id={task_id}",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)
    except TaskStartError as exc:
        status_map = {
            "task_not_found": 404,
            "invalid_task_status": 409,
            "overtime_not_approved": 409,
            "save_failed": 500,
        }
        status_code = status_map.get(exc.error_code, 500)
        if is_htmx(request):
            response = render(
                request,
                "unit/partials/_prioritized_tasks.html",
                {
                    **_unit_tasks_partial_context(user),
                    "task_action_error": exc.message,
                    "oob_toast_message": exc.message,
                    "oob_toast_level": "error",
                },
                status=status_code,
            )
            add_never_cache_headers(response)
            return response
        return plain_text_response(
            exc.message,
            status=status_code,
            never_cache=True,
        )

    formatted_start = (
        timezone.localtime(started_task.actual_start).strftime("%Y-%m-%d %H:%M")
        if started_task.actual_start is not None
        else ""
    )
    success_msg = f"Task #{started_task.task_id} marked as In Progress (started {formatted_start})."
    if is_htmx(request):
        response = render(
            request,
            "unit/partials/_prioritized_tasks.html",
            {
                **_unit_tasks_partial_context(user),
                "oob_toast_message": success_msg,
                "oob_toast_level": "success",
            },
            status=200,
        )
        add_never_cache_headers(response)
        return response

    messages.success(request, success_msg)
    return redirect("unit:dashboard")


@require_http_methods(["GET", "POST"])
@role_required(UserAccount.Role.UNIT_STAFF)
def phone_emergency_request_view(request: HttpRequest) -> HttpResponse:
    """UC-02 / BR-012 / TC-043: Encode a phone-in emergency request."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    if user.unit_id is None:
        return plain_text_response("No unit is assigned to this account.", status=403, never_cache=True)

    if request.method == "GET":
        form = PhoneEmergencyRequestForm()
        response = render(
            request,
            "unit/phone_request_form.html",
            {"interface_id": "IF-002", "user_account": user, "form": form, "error_message": ""},
            status=200,
        )
        add_never_cache_headers(response)
        return response

    form = PhoneEmergencyRequestForm(request.POST)
    if not form.is_valid():
        response = render(
            request,
            "unit/phone_request_form.html",
            {
                "interface_id": "IF-002",
                "user_account": user,
                "form": form,
                "error_message": "Please correct the highlighted fields.",
            },
            status=400,
        )
        add_never_cache_headers(response)
        return response

    linked_requester = form.cleaned_data.get("requester_id")
    try:
        created = encode_phone_emergency_request(
            actor=user,
            caller_name=form.cleaned_data.get("caller_name", ""),
            caller_department=form.cleaned_data["caller_department"],
            job_type=form.cleaned_data["job_type"],
            work_category=form.cleaned_data["work_category"],
            other_category_text=form.cleaned_data.get("other_category_text", ""),
            details=form.cleaned_data["details"],
            room_number=form.cleaned_data["room_number"],
            office_id=form.cleaned_data["office_id"].office_id,
            building_id=form.cleaned_data["building_id"].building_id,
            requester_id=linked_requester.user_id if linked_requester is not None else None,
        )
    except PermissionError:
        record_denied_access(
            user=user,
            path=request.path,
            method="POST",
            reason="Unauthorized phone emergency request encoding attempt",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)
    except PhoneRequestEncodingError as exc:
        for field_name, msg in exc.field_errors.items():
            form.add_error(field_name if field_name in form.fields else None, msg)
        status_code = 400 if exc.error_code == "validation_error" else 500
        response = render(
            request,
            "unit/phone_request_form.html",
            {
                "interface_id": "IF-002",
                "user_account": user,
                "form": form,
                "error_message": exc.message,
            },
            status=status_code,
        )
        add_never_cache_headers(response)
        return response

    messages.success(
        request,
        f"Encoded emergency phone request {created.request_number} as Submitted.",
    )
    return redirect("unit:dashboard")


@require_http_methods(["GET", "POST"])
@role_required(UserAccount.Role.UNIT_STAFF)
def task_priority_override_view(request: HttpRequest, task_id: int) -> HttpResponse:
    """IF-002 / FR-044 / BR-007 / CR-040: Manually override a task's priority level (1–4) with atomic audit logging."""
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
            reason=f"Cross-unit priority override access denied for task_id={task_id}",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    if request.method == "GET":
        form = TaskPriorityOverrideForm(initial={"priority_level": task.priority_level})
        response = render(
            request,
            "unit/task_priority_override.html",
            {
                "interface_id": "IF-002",
                "user_account": user,
                "task": task,
                "form": form,
                "error_message": "",
            },
            status=200,
        )
        add_never_cache_headers(response)
        return response

    form = TaskPriorityOverrideForm(request.POST)
    if not form.is_valid():
        response = render(
            request,
            "unit/task_priority_override.html",
            {
                "interface_id": "IF-002",
                "user_account": user,
                "task": task,
                "form": form,
                "error_message": "Please enter a valid priority level between 1 and 4.",
            },
            status=400,
        )
        add_never_cache_headers(response)
        return response

    try:
        updated = override_task_priority(
            actor=user,
            task=task,
            new_priority_level=form.cleaned_data["priority_level"],
            reason=form.cleaned_data.get("reason", ""),
        )
    except PermissionError:
        record_denied_access(
            user=user,
            path=request.path,
            method="POST",
            reason=f"Cross-unit priority override denied for task_id={task_id}",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)
    except TaskPriorityOverrideError as exc:
        for field_name, msg in exc.field_errors.items():
            form.add_error(field_name if field_name in form.fields else None, msg)
        status_map = {
            "invalid_priority_level": 400,
            "validation_error": 400,
            "task_not_found": 404,
            "invalid_task_status": 409,
            "save_failed": 500,
        }
        response = render(
            request,
            "unit/task_priority_override.html",
            {
                "interface_id": "IF-002",
                "user_account": user,
                "task": task,
                "form": form,
                "error_message": exc.message,
            },
            status=status_map.get(exc.error_code, 500),
        )
        add_never_cache_headers(response)
        return response

    messages.success(
        request,
        f"Updated Task #{updated.task_id} priority to Priority {updated.priority_level}.",
    )
    return redirect("unit:dashboard")
