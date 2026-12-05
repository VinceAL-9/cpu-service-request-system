"""Run the app locally with sample data and one-click sign-in per role.

    uv run python manage.py preview [port]
"""

import os

from django.conf import settings
from django.core.management import call_command
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = "Run the app on a local SQLite database with sample data and one link per role."

    def add_arguments(self, parser):
        parser.add_argument("port", nargs="?", default="8000")

    def handle(self, *args, **options):
        if os.environ.get("DATABASE_URL"):
            raise CommandError(
                "DATABASE_URL is set, so this would write sample accounts into a real database. "
                "Unset it (or move .env aside) and run the preview again."
            )
        if settings.DATABASES["default"]["ENGINE"] != "django.db.backends.sqlite3":
            raise CommandError("Preview only runs on the local SQLite database.")

        # The runserver child process inherits this and turns on the /preview/ routes.
        os.environ["FMS_PREVIEW"] = "1"

        from core.preview import seed_preview_data

        call_command("migrate", verbosity=0)
        seed_preview_data()

        port = options["port"]
        base = f"http://127.0.0.1:{port}"
        self.stdout.write(self.style.SUCCESS("\nPreview ready. Open a role:\n"))
        self.stdout.write(f"  All roles   {base}/preview/")
        self.stdout.write(f"  Requester   {base}/preview/requester/")
        self.stdout.write(f"  Unit staff  {base}/preview/unit/")
        self.stdout.write(f"  VPA         {base}/preview/vpa/\n")

        call_command("runserver", port)
