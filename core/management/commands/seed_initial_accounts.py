"""Idempotent management command to seed initial preset VPA, Unit Director, and FMS unit (AS-18)."""

import os

from django.core.management.base import BaseCommand
from django.db import transaction

from core.auth import hash_passcode, validate_passcode_complexity
from core.models import Unit, UserAccount


class Command(BaseCommand):
    """Provision preset VPA and Unit Director accounts from environment variables (no hardcoded secrets)."""

    help = "Seed initial active VPA, Unit Director, and default FMS Unit records idempotently (AS-18)."

    def _provision_account(
        self,
        *,
        login_id_env: str,
        passcode_env: str,
        given_name_env: str,
        family_name_env: str,
        default_given_name: str,
        default_family_name: str,
        role: str,
    ) -> UserAccount | None:
        login_id = os.environ.get(login_id_env, "").strip()
        raw_passcode = os.environ.get(passcode_env, "")
        if not login_id or not raw_passcode:
            self.stdout.write(
                self.style.WARNING(
                    f"Skipping {role} seed: set {login_id_env} and {passcode_env} in environment."
                )
            )
            return None

        errors = validate_passcode_complexity(raw_passcode)
        if errors:
            self.stderr.write(
                self.style.ERROR(f"Invalid passcode in {passcode_env}: {' '.join(errors)}")
            )
            return None

        account, created = UserAccount.objects.get_or_create(
            login_id=login_id,
            defaults={
                "given_name": os.environ.get(given_name_env, default_given_name).strip() or default_given_name,
                "family_name": os.environ.get(family_name_env, default_family_name).strip() or default_family_name,
                "passcode_hash": hash_passcode(raw_passcode),
                "role": role,
                "account_status": UserAccount.AccountStatus.ACTIVE,
                "is_active": True,
            },
        )
        action = "Created" if created else "Verified existing"
        self.stdout.write(self.style.SUCCESS(f"{action} {role} account: {account.login_id}"))
        return account

    @transaction.atomic
    def handle(self, *args: object, **options: object) -> None:
        self._provision_account(
            login_id_env="INITIAL_VPA_LOGIN_ID",
            passcode_env="INITIAL_VPA_PASSCODE",
            given_name_env="INITIAL_VPA_GIVEN_NAME",
            family_name_env="INITIAL_VPA_FAMILY_NAME",
            default_given_name="University",
            default_family_name="VPA",
            role=UserAccount.Role.VPA,
        )
        self._provision_account(
            login_id_env="INITIAL_DIRECTOR_LOGIN_ID",
            passcode_env="INITIAL_DIRECTOR_PASSCODE",
            given_name_env="INITIAL_DIRECTOR_GIVEN_NAME",
            family_name_env="INITIAL_DIRECTOR_FAMILY_NAME",
            default_given_name="Unit",
            default_family_name="Director",
            role=UserAccount.Role.UNIT_DIRECTOR,
        )

        # Ensure default FMS unit exists when a supervisor account is provided or already present.
        fms_sup_id = os.environ.get("INITIAL_FMS_SUPERVISOR_LOGIN_ID", "").strip()
        fms_sup_pass = os.environ.get("INITIAL_FMS_SUPERVISOR_PASSCODE", "")
        supervisor = None
        if fms_sup_id and fms_sup_pass and not validate_passcode_complexity(fms_sup_pass):
            supervisor, _ = UserAccount.objects.get_or_create(
                login_id=fms_sup_id,
                defaults={
                    "given_name": "FMS",
                    "family_name": "Supervisor",
                    "passcode_hash": hash_passcode(fms_sup_pass),
                    "role": UserAccount.Role.UNIT_STAFF,
                    "account_status": UserAccount.AccountStatus.ACTIVE,
                    "is_active": True,
                },
            )
        if supervisor is None:
            supervisor = UserAccount.objects.filter(
                role=UserAccount.Role.UNIT_STAFF,
                is_active=True,
                account_status=UserAccount.AccountStatus.ACTIVE,
            ).first()
        if supervisor is not None:
            unit, created = Unit.objects.get_or_create(
                name="Facilities Maintenance and Services",
                defaults={
                    "supervision_group": Unit.SupervisionGroup.UNDER_DIRECTOR,
                    "request_form_details": "Include building, room number, and concern details.",
                    "is_active": True,
                    "supervisor": supervisor,
                },
            )
            if supervisor.unit_id is None:
                supervisor.unit = unit
                supervisor.save(update_fields=["unit"])
            self.stdout.write(
                self.style.SUCCESS(f"{'Created' if created else 'Verified existing'} unit: {unit.name}")
            )
