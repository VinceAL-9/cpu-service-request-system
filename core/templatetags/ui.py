"""Presentation helpers shared by every role's templates."""

from django import template

register = template.Library()


@register.filter
def initials(full_name: str) -> str:
    """Return up to two uppercase initials (first and last word) for an avatar."""
    words = [word for word in str(full_name or "").replace(".", " ").split() if word[:1].isalpha()]
    if not words:
        return "?"
    if len(words) == 1:
        return words[0][:1].upper()
    return (words[0][:1] + words[-1][:1]).upper()


@register.filter
def first_name(full_name: str) -> str:
    """Return the first word of a full name for greetings."""
    parts = str(full_name or "").split()
    return parts[0] if parts else ""


@register.simple_tag
def preview_mode() -> bool:
    """True when the local one-click role preview (`manage.py preview`) is running."""
    from django.conf import settings

    return bool(getattr(settings, "PREVIEW_MODE", False))
