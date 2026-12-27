"""Presentation helpers shared by every role's templates (NFR-019, DR-089/DR-105)."""

from datetime import date, datetime
import os
from zoneinfo import ZoneInfo

from django import template
from django.conf import settings
from django.contrib.staticfiles import finders
from django.templatetags.static import static
from django.utils import timezone

register = template.Library()

MANILA_TZ = ZoneInfo("Asia/Manila")


def _extract_display_name(value: object) -> str:
    if value is None:
        return ""
    given = getattr(value, "given_name", None)
    family = getattr(value, "family_name", None)
    if given is not None or family is not None:
        return f"{given or ''} {family or ''}".strip()
    return str(value).strip()


def format_manila_datetime(value: datetime | date | None, *, include_seconds: bool = False) -> str:
    """Format a datetime in Asia/Manila as YYYY-MM-DD HH:MM (UTC+08:00) (NFR-019)."""
    if value is None:
        return "—"
    if isinstance(value, datetime):
        if timezone.is_naive(value):
            localized = timezone.make_aware(value, MANILA_TZ)
        else:
            localized = value.astimezone(MANILA_TZ)
    else:
        localized = datetime(value.year, value.month, value.day, 0, 0, 0, tzinfo=MANILA_TZ)
    if include_seconds:
        return localized.strftime("%Y-%m-%d %H:%M:%S UTC+08:00")
    return localized.strftime("%Y-%m-%d %H:%M (UTC+08:00)")


@register.filter
def manila_dt(value: datetime | date | None) -> str:
    """Render a datetime or date in Asia/Manila: YYYY-MM-DD HH:MM (UTC+08:00) (NFR-019)."""
    return format_manila_datetime(value, include_seconds=False)


@register.filter
def manila_audit_dt(value: datetime | date | None) -> str:
    """Render an audit timestamp in Asia/Manila: YYYY-MM-DD HH:MM:SS UTC+08:00 (FR-075, NFR-019)."""
    return format_manila_datetime(value, include_seconds=True)


@register.filter
def manila_input(value: datetime | None) -> str:
    """Render a datetime in HTML datetime-local input format (Asia/Manila)."""
    if value is None:
        return ""
    if timezone.is_naive(value):
        localized = timezone.make_aware(value, MANILA_TZ)
    else:
        localized = value.astimezone(MANILA_TZ)
    return localized.strftime("%Y-%m-%dT%H:%M")


@register.filter
def initials(value: object) -> str:
    """Return up to two uppercase initials for a UserAccount, CrewMember, or full name string."""
    full_name = _extract_display_name(value)
    words = [word for word in full_name.replace(".", " ").split() if word[:1].isalpha()]
    if not words:
        return "?"
    if len(words) == 1:
        return words[0][:1].upper()
    return (words[0][:1] + words[-1][:1]).upper()


@register.filter
def first_name(value: object) -> str:
    """Return the given name or first word for greetings."""
    if value is not None:
        given = getattr(value, "given_name", None)
        if given:
            return str(given).split()[0]
    parts = _extract_display_name(value).split()
    return parts[0] if parts else ""


@register.simple_tag
def asset(path: str) -> str:
    """Static URL with the file's modification time appended (`?v=…`)."""
    url = static(path)
    found = finders.find(path)
    if not found:
        return url
    try:
        version = int(os.path.getmtime(found))
    except OSError:
        return url
    return f"{url}?v={version}"


@register.simple_tag
def preview_mode() -> bool:
    """True when the local one-click role preview (`manage.py preview`) is running."""
    return bool(getattr(settings, "PREVIEW_MODE", False))
