"""HTTP views for the Unit Operations Interface (IF-013, SRS v3.1)."""

from django.contrib import messages
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.utils.cache import add_never_cache_headers
from django.views.decorators.http import require_GET, require_http_methods, require_POST
from django.views.decorators.vary import vary_on_headers

from core.auth import (
    ACCESS_DENIED_MESSAGE,
    authenticate_unit_staff,
    login_user,
    record_denied_access,
    role_required,
)
from core.models import Notification, UserAccount
from core.responses import is_htmx, plain_text_response
from core.templatetags.ui import manila_input
from unit.forms import (
    PhoneEmergencyRequestForm,
    TaskConversionForm,
    TaskCrewAssignmentForm,
    TaskEditForm,
    TaskEscalationForm,
    TaskFinishForm,
    TaskPriorityOverrideForm,
    TaskRescheduleForm,
    TaskStartForm,
    UnitStaffLoginForm,
)
from unit.services import (
    CrewAssignmentError,
    PhoneRequestEncodingError,
    TaskEditError,
    TaskEscalationError,
    TaskFinishError,
    TaskPriorityOverrideError,
    TaskRecordingError,
    TaskRescheduleError,
    TaskStartError,
    UnitServiceRequestAccessError,
    UnitServiceRequestNotFoundError,
    UnitTaskAccessError,
    UnitTaskNotFoundError,
    assign_available_crew_to_task,
    edit_pending_task,
    encode_phone_emergency_request,
    escalate_task_to_director,
    get_assigned_unit,
    get_unit_service_request,
    get_unit_task,
    group_unit_tasks,
    list_active_task_assignments,
    list_available_unit_crew,
    list_reassignable_assignments,
    list_reassignable_unit_crew,
    list_unit_incoming_requests,
    list_unit_tasks,
    mark_task_finished,
    mark_task_started,
    override_task_priority,
    record_task_for_request,
    reschedule_task_dates,
)


@require_http_methods(["GET", "POST"])
def unit_login_view(request: HttpRequest) -> HttpResponse:
    """Authenticate a unit-linked Unit Secretary or Supervisor (FR-061, NFR-017)."""
    existing_user: UserAccount | None = getattr(request, "user_account", None)
    if existing_user is not None:
        if existing_user.role == UserAccount.Role.UNIT_STAFF:
            return redirect("unit:dashboard")
        record_denied_access(user=existing_user, path=request.path, method=request.method or "GET")
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    if request.method == "GET":
        response = render(request, "unit/login.html", {"form": UnitStaffLoginForm(), "error_message": ""}, status=200)
        add_never_cache_headers(response)
        return response

    form = UnitStaffLoginForm(request.POST)
    if form.is_valid():
        login_id = form.cleaned_data["login_id"]
        passcode = form.cleaned_data["passcode"]
    else:
        login_id = request.POST.get("login_id", "")
        passcode = request.POST.get("passcode", "")
    result = authenticate_unit_staff(login_id=login_id, passcode=passcode, path=request.path)
    if result.authenticated and result.user is not None:
        login_user(request, result.user)
        return redirect("unit:dashboard")

    status_code = 429 if result.error_code == "cooldown_active" else 401
    response = render(request, "unit/login.html", {"form": form, "error_message": result.message}, status=status_code)
    if result.cooldown_remaining_seconds > 0:
        response["Retry-After"] = str(result.cooldown_remaining_seconds)
    add_never_cache_headers(response)
    return response


@require_GET
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.UNIT_STAFF)
def unit_dashboard_view(request: HttpRequest) -> HttpResponse:
    """IF-013 / FR-062: Unit operations dashboard (excludes DECLINED/DISCARDED)."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    unit = get_assigned_unit(user)
    now = timezone.now()
    request_groups = list_unit_incoming_requests(user)
    tasks = list(list_unit_tasks(user))
    context = {
        "interface_id": "IF-013",
        "user_account": user,
        "unit": unit,
        "request_groups": request_groups,
        "incoming_groups": request_groups,
        "request_count": sum(len(group["requests"]) for group in request_groups),
        "task_groups": group_unit_tasks(tasks),
        "tasks": tasks,
        "notifications": list(Notification.objects.filter(user=user).select_related("request").order_by("-created_at")[:10]),
        "today": now,
        "now": now,
    }
    response = render(request, "unit/dashboard.html", context, status=200)
    add_never_cache_headers(response)
    return response


@require_http_methods(["GET", "POST"])
@role_required(UserAccount.Role.UNIT_STAFF)
def phone_emergency_request_view(request: HttpRequest) -> HttpResponse:
    """IF-013 / FR-043: Encode a phone-in emergency request."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    if request.method == "GET":
        response = render(
            request,
            "unit/phone_request_form.html",
            {"interface_id": "IF-013", "user_account": user, "form": PhoneEmergencyRequestForm(), "error_message": ""},
            status=200,
        )
        add_never_cache_headers(response)
        return response

    form = PhoneEmergencyRequestForm(request.POST)
    if not form.is_valid():
        form.apply_error_accessibility_attrs()
        response = render(
            request,
            "unit/phone_request_form.html",
            {"interface_id": "IF-013", "user_account": user, "form": form, "error_message": "Please correct the highlighted fields."},
            status=400,
        )
        add_never_cache_headers(response)
        return response

    try:
        sr = encode_phone_emergency_request(
            actor=user,
            caller_name=form.cleaned_data.get("caller_name", ""),
            caller_department=form.cleaned_data["caller_department"],
            requester=form.cleaned_data.get("requester_id"),
            office=form.cleaned_data["office_id"],
            building=form.cleaned_data["building_id"],
            room_number=form.cleaned_data["room_number"],
            job_type=form.cleaned_data.get("job_type", ""),
            work_category=form.cleaned_data.get("work_category", ""),
            other_category_text=form.cleaned_data.get("other_category_text", ""),
            details=form.cleaned_data["details"],
        )
    except PhoneRequestEncodingError as exc:
        for field_name, msg in exc.field_errors.items():
            form.add_error(field_name if field_name in form.fields else None, msg)
        form.apply_error_accessibility_attrs()
        response = render(
            request,
            "unit/phone_request_form.html",
            {"interface_id": "IF-013", "user_account": user, "form": form, "error_message": exc.message},
            status=400,
        )
        add_never_cache_headers(response)
        return response

    messages.success(request, f"Phone emergency request {sr.request_number} encoded.")
    return redirect("unit:dashboard")


@require_http_methods(["GET", "POST"])
@role_required(UserAccount.Role.UNIT_STAFF)
def task_conversion_view(request: HttpRequest, request_id: int) -> HttpResponse:
    """IF-013 / FR-063: Convert a Routed request into a simplified Pending task."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    try:
        service_request = get_unit_service_request(user, request_id)
    except UnitServiceRequestNotFoundError:
        return plain_text_response("Service request not found.", status=404, never_cache=True)
    except UnitServiceRequestAccessError:
        record_denied_access(user=user, path=request.path, method=request.method or "GET")
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    if request.method == "GET":
        initial = {"priority_level": service_request.triage_priority or "Yellow"}
        response = render(
            request,
            "unit/task_convert.html",
            {"interface_id": "IF-013", "user_account": user, "service_request": service_request, "form": TaskConversionForm(initial=initial), "error_message": ""},
            status=200,
        )
        add_never_cache_headers(response)
        return response

    form = TaskConversionForm(request.POST)
    if not form.is_valid():
        form.apply_error_accessibility_attrs()
        response = render(
            request,
            "unit/task_convert.html",
            {"interface_id": "IF-013", "user_account": user, "service_request": service_request, "form": form, "error_message": "Please correct the highlighted fields."},
            status=400,
        )
        add_never_cache_headers(response)
        return response

    try:
        task = record_task_for_request(
            actor=user,
            service_request=service_request,
            description=form.cleaned_data["description"],
            priority_level=form.cleaned_data["priority_level"],
            planned_start=form.cleaned_data["planned_start"],
            planned_end=form.cleaned_data["planned_end"],
        )
    except TaskRecordingError as exc:
        for field_name, msg in exc.field_errors.items():
            form.add_error(field_name if field_name in form.fields else None, msg)
        form.apply_error_accessibility_attrs()
        status_code = {
            "already_converted": 409,
            "invalid_state": 409,
            "save_failed": 500,
        }.get(exc.error_code, 400)
        response = render(
            request,
            "unit/task_convert.html",
            {"interface_id": "IF-013", "user_account": user, "service_request": service_request, "form": form, "error_message": exc.message},
            status=status_code,
        )
        add_never_cache_headers(response)
        return response

    messages.success(request, f"Task #{task.task_id} created in Pending status.")
    return redirect("unit:dashboard")


@require_http_methods(["GET", "POST"])
@role_required(UserAccount.Role.UNIT_STAFF)
def task_edit_view(request: HttpRequest, task_id: int) -> HttpResponse:
    """IF-013 / FR-086: Edit a Pending task's description, layered priority, and planned dates in place (1:1)."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    try:
        task = get_unit_task(user, task_id)
    except UnitTaskNotFoundError:
        return plain_text_response("Task not found.", status=404, never_cache=True)
    except UnitTaskAccessError:
        record_denied_access(user=user, path=request.path, method=request.method or "GET")
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    initial_data = {
        "description": task.description,
        "priority_level": task.priority_level,
        "planned_start": manila_input(task.planned_start),
        "planned_end": manila_input(task.planned_end),
    }

    if request.method == "GET":
        is_pending = task.status == task.Status.PENDING
        response = render(
            request,
            "unit/task_edit.html",
            {
                "interface_id": "IF-013",
                "user_account": user,
                "task": task,
                "form": TaskEditForm(initial=initial_data),
                "error_message": "" if is_pending else "Only Pending tasks can be edited.",
            },
            status=200 if is_pending else 409,
        )
        add_never_cache_headers(response)
        return response

    if task.status != task.Status.PENDING:
        response = render(
            request,
            "unit/task_edit.html",
            {
                "interface_id": "IF-013",
                "user_account": user,
                "task": task,
                "form": TaskEditForm(request.POST),
                "error_message": "Only Pending tasks can be edited.",
            },
            status=409,
        )
        add_never_cache_headers(response)
        return response

    form = TaskEditForm(request.POST)
    if not form.is_valid():
        form.apply_error_accessibility_attrs()
        first_err = next(
            (str(errs[0]) for errs in form.errors.values() if errs),
            "Please correct the highlighted fields.",
        )
        response = render(
            request,
            "unit/task_edit.html",
            {
                "interface_id": "IF-013",
                "user_account": user,
                "task": task,
                "form": form,
                "error_message": first_err,
            },
            status=400,
        )
        add_never_cache_headers(response)
        return response

    try:
        updated_task = edit_pending_task(
            actor=user,
            task=task,
            description=form.cleaned_data["description"],
            priority_level=form.cleaned_data["priority_level"],
            planned_start=form.cleaned_data["planned_start"],
            planned_end=form.cleaned_data["planned_end"],
        )
    except TaskEditError as exc:
        for field_name, msg in exc.field_errors.items():
            form.add_error(field_name if field_name in form.fields else None, msg)
        form.apply_error_accessibility_attrs()
        status_code = {"invalid_state": 409, "save_failed": 500}.get(exc.error_code, 400)
        response = render(
            request,
            "unit/task_edit.html",
            {
                "interface_id": "IF-013",
                "user_account": user,
                "task": task,
                "form": form,
                "error_message": exc.message,
            },
            status=status_code,
        )
        add_never_cache_headers(response)
        return response

    messages.success(request, f"Task #{updated_task.task_id} updated.")
    return redirect("unit:dashboard")


@require_http_methods(["GET", "POST"])
@role_required(UserAccount.Role.UNIT_STAFF)
def task_escalate_view(request: HttpRequest, task_id: int) -> HttpResponse:
    """IF-013 / FR-064: Manually escalate a converted Pending task to the Unit Director."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    try:
        task = get_unit_task(user, task_id)
    except UnitTaskNotFoundError:
        return plain_text_response("Task not found.", status=404, never_cache=True)
    except UnitTaskAccessError:
        record_denied_access(user=user, path=request.path, method=request.method or "GET")
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    if request.method == "GET":
        response = render(
            request,
            "unit/task_escalate.html",
            {
                "interface_id": "IF-013",
                "user_account": user,
                "task": task,
                "form": TaskEscalationForm(),
                "error_message": "",
            },
            status=200,
        )
        add_never_cache_headers(response)
        return response

    form = TaskEscalationForm(request.POST)
    if not form.is_valid():
        form.apply_error_accessibility_attrs()
        first_err = next(
            (str(errs[0]) for errs in form.errors.values() if errs),
            "Please enter a reason for escalating this task.",
        )
        response = render(
            request,
            "unit/task_escalate.html",
            {
                "interface_id": "IF-013",
                "user_account": user,
                "task": task,
                "form": form,
                "error_message": first_err,
            },
            status=400,
        )
        add_never_cache_headers(response)
        return response

    try:
        escalated_task = escalate_task_to_director(
            actor=user,
            task=task,
            escalation_reason=form.cleaned_data["escalation_reason"],
        )
    except TaskEscalationError as exc:
        if exc.error_code in ("reason_required", "reason_too_long"):
            form.add_error("escalation_reason", exc.message)
            form.apply_error_accessibility_attrs()
        status_code = {
            "reason_required": 400,
            "reason_too_long": 400,
            "invalid_state": 409,
            "forward_failed": 500,
            "save_failed": 500,
        }.get(exc.error_code, 500)
        response = render(
            request,
            "unit/task_escalate.html",
            {
                "interface_id": "IF-013",
                "user_account": user,
                "task": exc.task or task,
                "form": form,
                "error_message": exc.message,
            },
            status=status_code,
        )
        add_never_cache_headers(response)
        return response

    messages.success(
        request,
        f"Task #{escalated_task.task_id} escalated to Unit Director for approval.",
    )
    return redirect("unit:dashboard")


@require_http_methods(["GET", "POST"])
@role_required(UserAccount.Role.UNIT_STAFF)
def task_reschedule_view(request: HttpRequest, task_id: int) -> HttpResponse:
    """IF-013 / FR-072: Reschedule task planned date-times with mandatory reason."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    try:
        task = get_unit_task(user, task_id)
    except UnitTaskNotFoundError:
        return plain_text_response("Task not found.", status=404, never_cache=True)
    except UnitTaskAccessError:
        record_denied_access(user=user, path=request.path, method=request.method or "GET")
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    if request.method == "GET":
        form = TaskRescheduleForm(
            initial={
                "planned_start": manila_input(task.planned_start),
                "planned_end": manila_input(task.planned_end),
            }
        )
        response = render(request, "unit/task_reschedule.html", {"interface_id": "IF-013", "user_account": user, "task": task, "form": form, "error_message": ""}, status=200)
        add_never_cache_headers(response)
        return response

    form = TaskRescheduleForm(request.POST)
    if not form.is_valid():
        form.apply_error_accessibility_attrs()
        first_err = next(
            (str(errs[0]) for errs in form.errors.values() if errs),
            "Please correct the highlighted fields.",
        )
        response = render(request, "unit/task_reschedule.html", {"interface_id": "IF-013", "user_account": user, "task": task, "form": form, "error_message": first_err}, status=400)
        add_never_cache_headers(response)
        return response

    try:
        reschedule_task_dates(
            actor=user,
            task=task,
            planned_start=form.cleaned_data["planned_start"],
            planned_end=form.cleaned_data["planned_end"],
            reason=form.cleaned_data["reason"],
        )
    except TaskRescheduleError as exc:
        for field_name, msg in exc.field_errors.items():
            form.add_error(field_name if field_name in form.fields else None, msg)
        form.apply_error_accessibility_attrs()
        status_code = {"invalid_state": 409, "save_failed": 500}.get(exc.error_code, 400)
        response = render(request, "unit/task_reschedule.html", {"interface_id": "IF-013", "user_account": user, "task": task, "form": form, "error_message": exc.message}, status=status_code)
        add_never_cache_headers(response)
        return response

    messages.success(request, f"Task #{task.task_id} rescheduled.")
    return redirect("unit:dashboard")


@require_http_methods(["GET", "POST"])
@role_required(UserAccount.Role.UNIT_STAFF)
def task_priority_override_view(request: HttpRequest, task_id: int) -> HttpResponse:
    """IF-013 / FR-074: Manually override a task's layered SLA priority."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    try:
        task = get_unit_task(user, task_id)
    except UnitTaskNotFoundError:
        return plain_text_response("Task not found.", status=404, never_cache=True)
    except UnitTaskAccessError:
        record_denied_access(user=user, path=request.path, method=request.method or "GET")
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    if request.method == "GET":
        form = TaskPriorityOverrideForm(initial={"priority_level": task.priority_level})
        response = render(request, "unit/task_priority_override.html", {"interface_id": "IF-013", "user_account": user, "task": task, "form": form, "error_message": ""}, status=200)
        add_never_cache_headers(response)
        return response

    form = TaskPriorityOverrideForm(request.POST)
    if not form.is_valid():
        form.apply_error_accessibility_attrs()
        response = render(request, "unit/task_priority_override.html", {"interface_id": "IF-013", "user_account": user, "task": task, "form": form, "error_message": "Please select a valid layered priority level."}, status=400)
        add_never_cache_headers(response)
        return response

    try:
        override_task_priority(
            actor=user,
            task=task,
            priority_level=form.cleaned_data["priority_level"],
            reason=form.cleaned_data.get("reason", ""),
        )
    except TaskPriorityOverrideError as exc:
        for field_name, msg in exc.field_errors.items():
            form.add_error(field_name if field_name in form.fields else None, msg)
        form.apply_error_accessibility_attrs()
        status_code = {"invalid_state": 409, "save_failed": 500}.get(exc.error_code, 400)
        response = render(request, "unit/task_priority_override.html", {"interface_id": "IF-013", "user_account": user, "task": task, "form": form, "error_message": exc.message}, status=status_code)
        add_never_cache_headers(response)
        return response

    messages.success(request, f"Task #{task.task_id} priority updated.")
    return redirect("unit:dashboard")


@require_http_methods(["GET", "POST"])
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.UNIT_STAFF)
def task_assign_crew_view(request: HttpRequest, task_id: int) -> HttpResponse:
    """IF-013 / FR-030, FR-084, FR-085: Assign available crew or pull out occupied crew."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    try:
        task = get_unit_task(user, task_id)
    except UnitTaskNotFoundError:
        return plain_text_response("Task not found.", status=404, never_cache=True)
    except UnitTaskAccessError:
        record_denied_access(user=user, path=request.path, method=request.method or "GET")
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    template = "unit/partials/_assignment_panels.html" if is_htmx(request) else "unit/task_assign.html"
    error_message = ""
    status_code = 200
    if request.method == "POST":
        form = TaskCrewAssignmentForm(request.POST)
        if form.is_valid():
            try:
                assign_available_crew_to_task(
                    actor=user,
                    task=task,
                    crew_id=form.cleaned_data["crew_id"],
                    release_reason=form.cleaned_data.get("release_reason", ""),
                )
                if not is_htmx(request):
                    messages.success(request, f"Crew assigned to Task #{task.task_id}.")
                    return redirect("unit:task_assign_crew", task_id=task.task_id)
            except CrewAssignmentError as exc:
                error_message = exc.message
                status_code = 409 if exc.error_code in ("on_leave", "already_assigned", "invalid_state") else 400
        else:
            error_message = "Please select a valid crew member."
            status_code = 400

    response = render(
        request,
        template,
        {
            "interface_id": "IF-013",
            "user_account": user,
            "task": task,
            "active_assignments": list_active_task_assignments(task),
            "available_crew": list_available_unit_crew(user),
            "reassignable_crew": list_reassignable_unit_crew(user, task),
            "reassignable_assignments": list_reassignable_assignments(user, task),
            "error_message": error_message,
        },
        status=status_code,
    )
    add_never_cache_headers(response)
    return response


@require_POST
@role_required(UserAccount.Role.UNIT_STAFF)
def task_start_view(request: HttpRequest, task_id: int) -> HttpResponse:
    """IF-013 / FR-070: Mark a Pending task as In Progress."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    try:
        task = get_unit_task(user, task_id)
    except UnitTaskNotFoundError:
        return plain_text_response("Task not found.", status=404, never_cache=True)
    except UnitTaskAccessError:
        record_denied_access(user=user, path=request.path, method="POST")
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    form = TaskStartForm(request.POST)
    actual_start = form.cleaned_data.get("actual_start") if form.is_valid() else None
    try:
        mark_task_started(actor=user, task=task, actual_start=actual_start)
    except TaskStartError as exc:
        messages.error(request, exc.message)
        return redirect("unit:dashboard")
    messages.success(request, f"Task #{task.task_id} started.")
    return redirect("unit:dashboard")


@require_POST
@role_required(UserAccount.Role.UNIT_STAFF)
def task_finish_view(request: HttpRequest, task_id: int) -> HttpResponse:
    """IF-013 / FR-071: Mark a task as Finished with Asia/Manila DateTime validation."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    try:
        task = get_unit_task(user, task_id)
    except UnitTaskNotFoundError:
        return plain_text_response("Task not found.", status=404, never_cache=True)
    except UnitTaskAccessError:
        record_denied_access(user=user, path=request.path, method="POST")
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    form = TaskFinishForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Invalid finish date and time.")
        return redirect("unit:dashboard")

    try:
        mark_task_finished(actor=user, task=task, actual_finish=form.cleaned_data.get("actual_finish"))
    except TaskFinishError as exc:
        messages.error(request, exc.message)
        return redirect("unit:dashboard")
    messages.success(request, f"Task #{task.task_id} marked Finished.")
    return redirect("unit:dashboard")
