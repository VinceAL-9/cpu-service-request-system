"""Composite database indexes for NFR-001 (VPA Unit View FR-007 and Supervisor Task List FR-023/FR-037)."""

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("core", "0003_prevent_service_request_deletion"),
    ]

    operations = [
        migrations.AddIndex(
            model_name="servicerequest",
            index=models.Index(
                fields=["unit", "submitted_at", "request_number"],
                name="idx_sr_unit_submitted_num",
            ),
        ),
        migrations.AddIndex(
            model_name="task",
            index=models.Index(
                fields=["-priority_level", "planned_start", "task_id"],
                name="idx_task_priority_start",
            ),
        ),
    ]
