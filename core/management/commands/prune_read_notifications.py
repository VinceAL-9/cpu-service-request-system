"""Management command to prune read notifications older than 1 year (AS-12, NFR-008)."""

from django.core.management.base import BaseCommand

from core.notifications import NOTIFICATION_RETENTION_DAYS, prune_expired_read_notifications


class Command(BaseCommand):
    help = "Delete read notifications older than 1 year (AS-12 / RA 10173 retention policy)."

    def add_arguments(self, parser) -> None:
        parser.add_argument(
            "--days",
            type=int,
            default=NOTIFICATION_RETENTION_DAYS,
            help="Retention period in days for read notifications (default: 365).",
        )

    def handle(self, *args, **options) -> None:
        days: int = options["days"]
        deleted = prune_expired_read_notifications(retention_days=days)
        self.stdout.write(f"Pruned {deleted} read notification(s) older than {days} days.")
