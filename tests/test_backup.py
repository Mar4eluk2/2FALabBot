"""Проверки прав и формата резервных копий."""

import base64
from io import BytesIO

import pytest

from app.security.backup_crypto import decrypt_into, encrypted_writer
from app.services import AccessDeniedError, ServiceError, UserSession
from app.services import backup_schedule
from app.services.backup_service import BackupService


def test_backup_service_rbac_permissions():
    """Проверяет, что операции с бэкапами запрещены всем, кроме admin."""
    pharm_session = UserSession(
        user_id=2, full_name="Фармацевт", login="pharmacist", role_name="pharmacist", status="approved"
    )
    reader_session = UserSession(
        user_id=3, full_name="Читатель", login="reader", role_name="reader", status="approved"
    )

    with pytest.raises(AccessDeniedError):
        BackupService.list_backups(caller=pharm_session)

    with pytest.raises(AccessDeniedError):
        BackupService.create_backup(caller=pharm_session)

    with pytest.raises(AccessDeniedError):
        BackupService.verify_backup(caller=reader_session, file_path="dummy.bak")

    with pytest.raises(AccessDeniedError):
        BackupService.restore_database(
            caller=reader_session,
            backup_file_path="dummy.bak",
            admin_password="pwd",
            confirm_db_name="PharmacyAuthDB",
        )


@pytest.fixture
def backup_key(monkeypatch):
    monkeypatch.setenv("BACKUP_ENCRYPTION_KEY", base64.b64encode(bytes(range(32))).decode())


def test_encrypted_archive_rejects_changes_and_wrong_kind(tmp_path, backup_key):
    target = tmp_path / "events.phbevents"
    payload = b"private record" * 100
    with encrypted_writer(target, b"E") as output:
        output.write(payload[:10])
        output.write(payload[10:])
    assert payload not in target.read_bytes()
    recovered = BytesIO()
    decrypt_into(target, b"E", recovered)
    assert recovered.getvalue() == payload
    with pytest.raises(ServiceError):
        decrypt_into(target, b"D", BytesIO())
    damaged = bytearray(target.read_bytes())
    damaged[-1] ^= 1
    target.write_bytes(damaged)
    with pytest.raises(ServiceError):
        decrypt_into(target, b"E", BytesIO())


def test_combined_schedule_keeps_completed_part_on_retry(tmp_path, monkeypatch):
    monkeypatch.setattr(backup_schedule, "_settings_path", lambda: tmp_path / "schedule.json")
    monkeypatch.setattr(BackupService, "_get_backup_directory", lambda: tmp_path)
    monkeypatch.setattr(backup_schedule, "log_event", lambda *args, **kwargs: None)
    backup_schedule._write_schedule({"both": {"hours": 24, "due": 0}})
    calls = []

    def database(run_id):
        calls.append(("database", run_id))
        (tmp_path / f"database_{run_id}.phbdb").touch()

    def application(run_id):
        calls.append(("application", run_id))
        if len(calls) == 2:
            raise OSError("unavailable")
        (tmp_path / f"application_{run_id}.phbapp").touch()

    monkeypatch.setattr(BackupService, "create_scheduled_backup", database)
    monkeypatch.setattr(backup_schedule, "create_application_backup", application)
    backup_schedule.run_due_backups()
    state = backup_schedule.read_schedule()
    assert "run_id" in state["both"]
    state["both"]["due"] = 0
    backup_schedule._write_schedule(state)
    backup_schedule.run_due_backups()
    assert calls == [("database", state["both"]["run_id"]),
                     ("application", state["both"]["run_id"]),
                     ("application", state["both"]["run_id"])]
    assert "run_id" not in backup_schedule.read_schedule()["both"]
