"""HTTP views for the Requester user-class application (IF-002 / IF-003, FR-011 to FR-015)."""

from urllib.parse import urlencode

from django.conf import settings
from django.contrib import messages
from django.core.paginator import Paginator
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.utils.cache import add_never_cache_headers
from django.views.decorators.http import require_GET, require_http_methods, require_POST
from django.views.decorators.vary import vary_on_headers

from core.auth import (
    ACCESS_DENIED_MESSAGE,
    login_user,
    record_denied_access,
    role_required,
)
from core.models import ServiceRequest, Task, UserAccount
from core.routing import resolve_responsible_unit
from core.views import service_request_delete_blocked_view
from core.responses import is_htmx, plain_text_response
from requester.forms import (
    RequesterLoginForm,
    RequesterRegistrationForm,
    ServiceRequestForm,
    TaskConfirmationForm,
    TaskDenialForm,
)
from requester.services import (
    REQUESTER_REQUESTS_DEFAULT_PAGE_SIZE,
    REQUESTER_REQUESTS_MAX_PAGE_SIZE,
    RequesterRegistrationError,
    RequesterRequestListPage,
    ServiceRequestAccessError,
    ServiceRequestSubmissionError,
    TaskConfirmationError,
    TaskDenialError,
    authenticate_requester,
    confirm_finished_task,
    deny_finished_task,
    get_requester_service_request,
    list_requester_notifications,
    list_requester_service_requests,
    register_requester,
    submit_service_request,
)

_REGISTRATION_ERROR_STATUS_MAP: dict[str, int] = {
    "duplicate_faculty_id": 409,
    "student_excluded": 403,
    "approval_queue_failed": 500,
    "save_failed": 500,
}


def _first_form_error_message(form: RequesterRegistrationForm) -> str:
    """Return the first validation error message from form errors."""
    for field_errors in form.errors.values():
        if field_errors:
            return str(field_errors[0])
    return "Invalid registration submission."


def _render_register_page(
    request: HttpRequest,
    *,
    form: RequesterRegistrationForm,
    error_message: str = "",
    status: int = 200,
) -> HttpResponse:
    response = render(
        request,
        "requester/register.html",
        {
            "interface_id": "IF-002",
            "form": form,
            "error_message": error_message,
        },
        status=status,
    )
    add_never_cache_headers(response)
    return response


def _job_type_routes() -> dict[str, int]:
    """Job type -> the unit_id it routes to (FR-017), so the form can pre-pick the unit."""
    routes: dict[str, int] = {}
    for job_type in ServiceRequest.JobType.values:
        unit = resolve_responsible_unit(job_type)
        if unit is not None:
            routes[job_type] = unit.unit_id
    return routes


def _parse_positive_int(raw_value: str | None, default: int | None) -> int | None:
    """Parse a positive integer query parameter or return default."""
    if raw_value is None:
        return default
    try:
        parsed = int(raw_value)
    except (TypeError, ValueError):
        return default
    return parsed if parsed > 0 else default


@require_GET
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.REQUESTER)
def requester_dashboard_view(request: HttpRequest) -> HttpResponse:
    """IF-003 / FR-014: Requester role landing screen with submitted service request list."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    page = _parse_positive_int(request.GET.get("page"), 1) or 1
    page_size = _parse_positive_int(request.GET.get("page_size"), None)
    raw_status = (request.GET.get("status") or "").strip()
    status_filter = raw_status if raw_status in ServiceRequest.Status.values else ""

    if status_filter:
        default_size = int(
            getattr(settings, "REQUESTER_REQUESTS_DEFAULT_PAGE_SIZE", REQUESTER_REQUESTS_DEFAULT_PAGE_SIZE)
        )
        max_size = int(
            getattr(settings, "REQUESTER_REQUESTS_MAX_PAGE_SIZE", REQUESTER_REQUESTS_MAX_PAGE_SIZE)
        )
        resolved_page_size = default_size if page_size is None or page_size <= 0 else min(page_size, max_size)
        queryset = (
            ServiceRequest.objects.select_related("office", "building", "unit", "task")
            .prefetch_related("photos")
            .filter(requester=user, status=status_filter)
            .order_by("-submitted_at", "-request_id")
        )
        paginator = Paginator(queryset, resolved_page_size)
        page_obj = paginator.get_page(page)
        request_page = RequesterRequestListPage(
            requests=tuple(page_obj.object_list),
            total_count=paginator.count,
            page_number=page_obj.number,
            total_pages=paginator.num_pages,
            has_previous=page_obj.has_previous(),
            has_next=page_obj.has_next(),
            page_size=resolved_page_size,
        )
        total_requests_count = ServiceRequest.objects.filter(requester=user).count()
    else:
        request_page = list_requester_service_requests(user, page=page, page_size=page_size)
        total_requests_count = request_page.total_count

    prev_params: dict[str, str | int] = {"page": request_page.page_number - 1, "page_size": request_page.page_size}
    next_params: dict[str, str | int] = {"page": request_page.page_number + 1, "page_size": request_page.page_size}
    if status_filter:
        prev_params["status"] = status_filter
        next_params["status"] = status_filter

    context = {
        "interface_id": "IF-003",
        "user_account": user,
        "request_page": request_page,
        "service_requests": request_page.requests,
        "active_status": status_filter,
        "status_choices": list(ServiceRequest.Status.values),
        "total_requests_count": total_requests_count,
        "prev_url": f"?{urlencode(prev_params)}" if request_page.has_previous else "",
        "next_url": f"?{urlencode(next_params)}" if request_page.has_next else "",
        "pagination_summary": (
            f"Page {request_page.page_number} of {request_page.total_pages} "
            f"({request_page.total_count} total)"
        ),
    }
    if is_htmx(request):
        response = render(request, "requester/partials/_requests_list.html", context, status=200)
        add_never_cache_headers(response)
        return response

    context["notifications"] = list(list_requester_notifications(user))
    response = render(request, "requester/dashboard.html", context, status=200)
    add_never_cache_headers(response)
    return response


def _render_request_detail(
    request: HttpRequest,
    *,
    user: UserAccount,
    service_request: ServiceRequest,
    confirmation_form: TaskConfirmationForm | None = None,
    denial_form: TaskDenialForm | None = None,
    error_message: str = "",
    oob_toast_message: str = "",
    oob_toast_level: str = "success",
    status: int = 200,
) -> HttpResponse:
    context = {
        "interface_id": "IF-003",
        "user_account": user,
        "service_request": service_request,
        "confirmation_form": confirmation_form or TaskConfirmationForm(),
        "denial_form": denial_form or TaskDenialForm(),
        "rating_choices": Task.SatisfactionRating.choices,
        "error_message": error_message,
        "oob_toast_message": oob_toast_message,
        "oob_toast_level": oob_toast_level,
    }
    template_name = (
        "requester/partials/_request_detail_body.html"
        if is_htmx(request)
        else "requester/request_detail.html"
    )
    response = render(request, template_name, context, status=status)
    add_never_cache_headers(response)
    return response


@require_http_methods(["GET", "DELETE"])
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.REQUESTER)
def service_request_detail_view(request: HttpRequest, request_id: int) -> HttpResponse:
    """IF-003 / FR-018 / BR-018: View details of a single ServiceRequest strictly owned by the logged-in requester."""
    if request.method == "DELETE":
        return service_request_delete_blocked_view(request, request_id)
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    try:
        service_request = get_requester_service_request(
            user,
            request_id=request_id,
            path=request.path,
        )
    except ServiceRequestAccessError as exc:
        if exc.error_code == "forbidden":
            return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=True)
        return plain_text_response(exc.message, status=404, never_cache=True)

    return _render_request_detail(request, user=user, service_request=service_request)


@require_POST
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.REQUESTER)
def task_confirm_view(request: HttpRequest, request_id: int) -> HttpResponse:
    """IF-003 / FR-020 / UC-06: Confirm a Finished task with satisfaction rating (default Fair) and optional feedback."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    form = TaskConfirmationForm(request.POST)
    form.is_valid()
    rating_input: str = form.cleaned_data.get("satisfaction_rating", "")
    feedback_input: str = form.cleaned_data.get("feedback", "")

    try:
        task = confirm_finished_task(
            requester=user,
            request_id=request_id,
            satisfaction_rating=rating_input,
            feedback=feedback_input,
            path=request.path,
        )
    except TaskConfirmationError as exc:
        if exc.error_code == "forbidden":
            return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=True)
        if exc.error_code == "not_found":
            return plain_text_response(exc.message, status=404, never_cache=True)

        for field_name, msg in exc.field_errors.items():
            form.add_error(field_name if field_name in form.fields else None, msg)
        try:
            service_request = get_requester_service_request(
                user,
                request_id=request_id,
                path=request.path,
            )
        except ServiceRequestAccessError as access_exc:
            if access_exc.error_code == "forbidden":
                return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=True)
            return plain_text_response(access_exc.message, status=404, never_cache=True)
        status_map = {
            "invalid_rating": 400,
            "feedback_too_long": 400,
            "invalid_state": 409,
            "save_failed": 500,
        }
        return _render_request_detail(
            request,
            user=user,
            service_request=service_request,
            confirmation_form=form,
            error_message=exc.message,
            status=status_map.get(exc.error_code, 500),
        )

    success_msg = f"Completion confirmed with rating '{task.satisfaction_rating}'."
    if is_htmx(request):
        try:
            service_request = get_requester_service_request(
                user,
                request_id=request_id,
                path=request.path,
            )
        except ServiceRequestAccessError as access_exc:
            if access_exc.error_code == "forbidden":
                return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=True)
            return plain_text_response(access_exc.message, status=404, never_cache=True)
        return _render_request_detail(
            request,
            user=user,
            service_request=service_request,
            oob_toast_message=success_msg,
            oob_toast_level="success",
            status=200,
        )

    messages.success(request, success_msg)
    return redirect("requester:request_detail", request_id=request_id)


@require_POST
@vary_on_headers("HX-Request")
@role_required(UserAccount.Role.REQUESTER)
def task_deny_view(request: HttpRequest, request_id: int) -> HttpResponse:
    """IF-003 / FR-021 / UC-06 / UC-17: Deny a Finished task with mandatory reason, returning it to Pending."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]
    form = TaskDenialForm(request.POST)
    form.is_valid()
    denial_reason_input: str = form.cleaned_data.get("denial_reason", "")

    try:
        deny_finished_task(
            requester=user,
            request_id=request_id,
            denial_reason=denial_reason_input,
            path=request.path,
        )
    except TaskDenialError as exc:
        if exc.error_code == "forbidden":
            return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=True)
        if exc.error_code == "not_found":
            return plain_text_response(exc.message, status=404, never_cache=True)

        for field_name, msg in exc.field_errors.items():
            form.add_error(field_name if field_name in form.fields else None, msg)
        try:
            service_request = get_requester_service_request(
                user,
                request_id=request_id,
                path=request.path,
            )
        except ServiceRequestAccessError as access_exc:
            if access_exc.error_code == "forbidden":
                return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=True)
            return plain_text_response(access_exc.message, status=404, never_cache=True)
        status_map = {
            "reason_required": 400,
            "reason_too_long": 400,
            "invalid_state": 409,
            "save_failed": 500,
        }
        return _render_request_detail(
            request,
            user=user,
            service_request=service_request,
            denial_form=form,
            error_message=exc.message,
            status=status_map.get(exc.error_code, 500),
        )

    warning_msg = "Task completion denied. The task has been returned to Pending and the unit supervisor has been notified."
    if is_htmx(request):
        try:
            service_request = get_requester_service_request(
                user,
                request_id=request_id,
                path=request.path,
            )
        except ServiceRequestAccessError as access_exc:
            if access_exc.error_code == "forbidden":
                return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=True)
            return plain_text_response(access_exc.message, status=404, never_cache=True)
        return _render_request_detail(
            request,
            user=user,
            service_request=service_request,
            oob_toast_message=warning_msg,
            oob_toast_level="warning",
            status=200,
        )

    messages.warning(request, warning_msg)
    return redirect("requester:request_detail", request_id=request_id)


@require_http_methods(["GET", "POST"])
@role_required(UserAccount.Role.REQUESTER)
def service_request_create_view(request: HttpRequest) -> HttpResponse:
    """IF-003 / UC-01 / FR-015: Submit a standardized ServiceRequest to a registered Unit."""
    user: UserAccount = request.user_account  # type: ignore[attr-defined]

    if request.method == "GET":
        initial_data = {"office": user.office_id} if user.office_id else None
        response = render(
            request,
            "requester/request_create.html",
            {
                "interface_id": "IF-003",
                "user_account": user,
                "job_type_routes": _job_type_routes(),
                "form": ServiceRequestForm(initial=initial_data),
                "error_message": "",
            },
            status=200,
        )
        add_never_cache_headers(response)
        return response

    form = ServiceRequestForm(request.POST)
    if not form.is_valid():
        form.apply_error_accessibility_attrs()
        response = render(
            request,
            "requester/request_create.html",
            {
                "interface_id": "IF-003",
                "user_account": user,
                "job_type_routes": _job_type_routes(),
                "form": form,
                "error_message": "Please correct the highlighted fields.",
            },
            status=400,
        )
        add_never_cache_headers(response)
        return response

    try:
        service_request = submit_service_request(
            requester=user,
            unit=form.cleaned_data["unit"],
            job_type=form.cleaned_data["job_type"],
            work_category=form.cleaned_data["work_category"],
            other_category_text=form.cleaned_data.get("other_category_text", ""),
            details=form.cleaned_data["details"],
            room_number=form.cleaned_data["room_number"],
            office=form.cleaned_data["office"],
            building=form.cleaned_data["building"],
        )
    except ServiceRequestSubmissionError as exc:
        for field_name, msg in exc.field_errors.items():
            form.add_error(field_name if field_name in form.fields else None, msg)
        form.apply_error_accessibility_attrs()
        status_code = 500 if exc.error_code == "save_failed" else 400
        response = render(
            request,
            "requester/request_create.html",
            {
                "interface_id": "IF-003",
                "user_account": user,
                "job_type_routes": _job_type_routes(),
                "form": form,
                "error_message": exc.message,
            },
            status=status_code,
        )
        add_never_cache_headers(response)
        return response

    if service_request.unit_id is None:
        messages.warning(
            request,
            f"Service request {service_request.request_number} is held because no registered unit "
            f"handles '{service_request.job_type}'. The VPA has been alerted.",
        )
    else:
        messages.success(
            request,
            f"Service request {service_request.request_number} submitted successfully.",
        )
    return redirect("requester:dashboard")


@require_http_methods(["GET", "POST"])
def requester_login_view(request: HttpRequest) -> HttpResponse:
    """IF-002 / FR-013 / UC-15: Authenticate an ACTIVE Requester with faculty ID and 15-character passcode."""
    existing_user: UserAccount | None = getattr(request, "user_account", None)
    if existing_user is not None:
        if existing_user.role == UserAccount.Role.REQUESTER:
            return redirect("requester:dashboard")
        record_denied_access(
            user=existing_user,
            path=request.path,
            method=request.method or "GET",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    if request.method == "GET":
        response = render(
            request,
            "requester/login.html",
            {
                "interface_id": "IF-002",
                "form": RequesterLoginForm(),
                "error_message": "",
            },
            status=200,
        )
        add_never_cache_headers(response)
        return response

    form = RequesterLoginForm(request.POST)
    if not form.is_valid():
        response = render(
            request,
            "requester/login.html",
            {
                "interface_id": "IF-002",
                "form": form,
                "error_message": "Invalid login request.",
            },
            status=400,
        )
        add_never_cache_headers(response)
        return response

    result = authenticate_requester(
        login_id=form.cleaned_data.get("login_id", ""),
        passcode=form.cleaned_data.get("passcode", ""),
        path=request.path,
    )
    if result.authenticated and result.user is not None:
        login_user(request, result.user)
        return redirect("requester:dashboard")

    status_code = 429 if result.error_code == "cooldown_active" else 401
    response = render(
        request,
        "requester/login.html",
        {
            "interface_id": "IF-002",
            "form": form,
            "error_message": result.message,
        },
        status=status_code,
    )
    if result.cooldown_remaining_seconds > 0:
        response["Retry-After"] = str(result.cooldown_remaining_seconds)
    add_never_cache_headers(response)
    return response


@require_http_methods(["GET", "POST"])
def requester_register_view(request: HttpRequest) -> HttpResponse:
    """IF-002 / UC-08 / FR-011 / FR-012: Public registration screen for authorized faculty."""
    existing_user: UserAccount | None = getattr(request, "user_account", None)
    if existing_user is not None:
        if existing_user.role == UserAccount.Role.REQUESTER:
            return redirect("requester:dashboard")
        record_denied_access(
            user=existing_user,
            path=request.path,
            method=request.method or "GET",
        )
        return plain_text_response(ACCESS_DENIED_MESSAGE, status=403, never_cache=False)

    if request.method == "GET":
        return _render_register_page(request, form=RequesterRegistrationForm(), status=200)

    form = RequesterRegistrationForm(request.POST)
    if not form.is_valid():
        status_code = _REGISTRATION_ERROR_STATUS_MAP.get(form.error_code, 400)
        return _render_register_page(
            request,
            form=form,
            error_message=_first_form_error_message(form),
            status=status_code,
        )

    try:
        account = register_requester(
            login_id=form.cleaned_data["login_id"],
            full_name=form.cleaned_data["full_name"],
            passcode=form.cleaned_data["passcode"],
            affiliation=form.cleaned_data["affiliation"],
            office=form.cleaned_data["office"],
            privacy_consent=bool(form.cleaned_data.get("privacy_consent", False)),
        )
    except RequesterRegistrationError as exc:
        status_code = _REGISTRATION_ERROR_STATUS_MAP.get(exc.error_code, 400)
        return _render_register_page(
            request,
            form=form,
            error_message=exc.message,
            status=status_code,
        )

    messages.success(
        request,
        f"Registration submitted for '{account.full_name}' ({account.login_id}). "
        "Your account is PENDING VPA approval.",
    )
    return redirect("requester:register")
