"""Database-level trigger preventing deletion of ServiceRequest records (FR-041, BR-017, IF-007, NFR-008)."""

from django.db import migrations


def create_prevent_delete_trigger(apps, schema_editor) -> None:
    vendor = schema_editor.connection.vendor
    if vendor == "postgresql":
        schema_editor.execute(
            """
            CREATE OR REPLACE FUNCTION prevent_service_request_delete()
            RETURNS trigger AS $$
            BEGIN
                RAISE EXCEPTION 'Service requests cannot be deleted (BR-017).';
            END;
            $$ LANGUAGE plpgsql;

            DROP TRIGGER IF EXISTS trg_prevent_service_request_delete ON service_request;
            CREATE TRIGGER trg_prevent_service_request_delete
            BEFORE DELETE ON service_request
            FOR EACH ROW EXECUTE FUNCTION prevent_service_request_delete();
            """
        )
    elif vendor == "sqlite":
        schema_editor.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_prevent_service_request_delete
            BEFORE DELETE ON service_request
            BEGIN
                SELECT RAISE(ABORT, 'Service requests cannot be deleted (BR-017).');
            END;
            """
        )


def drop_prevent_delete_trigger(apps, schema_editor) -> None:
    vendor = schema_editor.connection.vendor
    if vendor == "postgresql":
        schema_editor.execute(
            """
            DROP TRIGGER IF EXISTS trg_prevent_service_request_delete ON service_request;
            DROP FUNCTION IF EXISTS prevent_service_request_delete();
            """
        )
    elif vendor == "sqlite":
        schema_editor.execute(
            "DROP TRIGGER IF EXISTS trg_prevent_service_request_delete;"
        )


class Migration(migrations.Migration):
    dependencies = [
        ("core", "0002_alter_servicerequest_unit"),
    ]

    operations = [
        migrations.RunPython(
            create_prevent_delete_trigger,
            reverse_code=drop_prevent_delete_trigger,
        ),
    ]
