"""Контроль состояния импорта и архивирование с проверкой перед удалением."""

import base64
from contextlib import closing, contextmanager, nullcontext
from datetime import datetime, timedelta, timezone
from io import BytesIO
import json
import subprocess
import sys
from unittest.mock import Mock
from uuid import uuid4

import pyodbc
import pytest

from app.config import config
from app.services import AccessDeniedError, ServiceError, backup_schedule, event_backup, sql_audit


def test_sql_audit_status_survives_restart_and_keeps_success_on_failure(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    stamp = datetime(2026, 11, 28, 16, 30, tzinfo=timezone.utc)
    assert sql_audit.read_import_status() == (None, False)
    assert not sql_audit.update_import_status(failed=False, successful_at=stamp)
    assert sql_audit.update_import_status(failed=True, successful_at=None)

    child = subprocess.check_output(
        [sys.executable, "-B", "-c",
         "from app.services.sql_audit import read_import_status; "
         "stamp, failed = read_import_status(); print(stamp.isoformat(), failed)"],
        text=True,
    )
    assert child.strip() == f"{stamp.isoformat()} True"
    assert sql_audit.update_import_status(failed=False, successful_at=stamp - timedelta(minutes=1))
    assert sql_audit.read_import_status() == (stamp, False)


def test_busy_import_does_not_overwrite_previous_status(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    stamp = datetime(2026, 11, 28, tzinfo=timezone.utc)
    sql_audit.update_import_status(failed=True, successful_at=stamp)
    monkeypatch.setattr(backup_schedule, "import_sql_audit", Mock(return_value=None))
    backup_schedule.run_sql_audit_import()
    assert sql_audit.read_import_status() == (stamp, True)


def test_import_records_success_before_later_batch_failure(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    log = Mock()
    monkeypatch.setattr(backup_schedule, "log_event", log)
    monkeypatch.setattr(backup_schedule, "import_sql_audit",
                        Mock(side_effect=[sql_audit.BATCH_SIZE, OSError("unavailable")]))
    backup_schedule.run_sql_audit_import()
    stamp, failed = sql_audit.read_import_status()
    assert stamp is not None and failed
    assert log.call_args.args[1] == "SQL_AUDIT_IMPORT_FAILED"

    monkeypatch.setattr(backup_schedule, "import_sql_audit", Mock(return_value=0))
    backup_schedule.run_sql_audit_import()
    next_stamp, failed = sql_audit.read_import_status()
    assert next_stamp >= stamp and not failed
    assert log.call_args.args[1] == "SQL_AUDIT_IMPORT_RECOVERED"


@pytest.fixture
def retention(monkeypatch, tmp_path):
    monkeypatch.setattr(backup_schedule, "_retention_path", lambda: tmp_path / "retention.json")
    monkeypatch.setattr(backup_schedule, "_worker_lock", lambda: nullcontext(True))
    monkeypatch.setattr(backup_schedule, "_database_operation", nullcontext)
    monkeypatch.setattr(backup_schedule.BackupService, "_get_backup_directory", lambda: tmp_path)
    task = Mock()
    log = Mock()
    archive = Mock()
    monkeypatch.setattr(backup_schedule, "_register_windows_task", task)
    monkeypatch.setattr(backup_schedule, "log_event", log)
    monkeypatch.setattr(backup_schedule, "archive_expired_events", archive)
    return task, log, archive


def test_retention_requires_admin_and_is_disabled_until_configured(retention, admin_session, reader_session, tmp_path):
    task, log, archive = retention
    assert backup_schedule.read_event_retention() == 0
    backup_schedule.run_event_retention()
    archive.assert_not_called()
    with pytest.raises(AccessDeniedError):
        backup_schedule.configure_event_retention(reader_session, 14)
    with pytest.raises(ServiceError):
        backup_schedule.configure_event_retention(admin_session, -1)
    task.assert_not_called()

    backup_schedule.configure_event_retention(admin_session, 14)
    assert backup_schedule.read_event_retention() == 14
    task.assert_called_once()
    archive.return_value = (tmp_path / "events_auto_test.phbevents", 5)
    backup_schedule.run_event_retention()
    archive.assert_called_once_with(tmp_path, 14)
    assert log.call_args.args[1] == "EVENT_ARCHIVE_CREATED"
    assert log.call_args.kwargs["details"]["events"] == 5

    backup_schedule.configure_event_retention(admin_session, 0)
    assert backup_schedule.read_event_retention() == 0
    backup_schedule.run_event_retention()
    assert archive.call_count == 1


def test_retention_retries_after_error_without_repeating_failure_each_cycle(retention, admin_session):
    _, log, archive = retention
    backup_schedule.configure_event_retention(admin_session, 10)
    archive.side_effect = OSError("disk offline")
    backup_schedule.run_event_retention()
    assert log.call_args.args[1] == "EVENT_ARCHIVE_FAILED"
    backup_schedule.run_event_retention()
    assert archive.call_count == 1

    backup_schedule._write_settings(backup_schedule._retention_path(), {"days": 10, "retry_after": 0})
    archive.side_effect = None
    archive.return_value = None
    backup_schedule.run_event_retention()
    assert archive.call_count == 2


@pytest.fixture
def archive_key(monkeypatch):
    monkeypatch.setenv("BACKUP_ENCRYPTION_KEY", base64.b64encode(bytes(range(32))).decode("ascii"))


def test_archive_never_deletes_if_verification_fails_and_reuses_file(tmp_path, monkeypatch, archive_key):
    row = (1, str(uuid4()), datetime(2020, 1, 1), "SYSTEM", "INFO", "TEST", None, None,
           None, None, "app", None, "synthetic record", None)
    cursor = Mock()
    cursor.execute.return_value = cursor
    cursor.fetchall.return_value = [row]
    cursor.fetchval.return_value = 1
    connection = Mock()
    connection.cursor.return_value = cursor
    monkeypatch.setattr(event_backup.pyodbc, "connect", Mock(return_value=connection))

    decrypt = event_backup.decrypt_into
    with monkeypatch.context() as failing:
        failing.setattr(event_backup, "decrypt_into", Mock(side_effect=ServiceError("invalid archive")))
        with pytest.raises(ServiceError, match="invalid archive"):
            event_backup.archive_expired_events(tmp_path, 90)
    connection.commit.assert_not_called()
    assert not any("DELETE" in call.args[0] for call in cursor.execute.call_args_list)
    created = next(tmp_path.glob("*.phbevents"))
    assert b"synthetic record" not in created.read_bytes()

    verifier = Mock(wraps=decrypt)
    monkeypatch.setattr(event_backup, "decrypt_into", verifier)
    monkeypatch.setattr(event_backup, "encrypted_writer", Mock(side_effect=AssertionError("rewritten archive")))
    assert event_backup.archive_expired_events(tmp_path, 90) == (created, 1)
    verifier.assert_called_once()
    connection.commit.assert_called_once()
    delete = next(call for call in cursor.execute.call_args_list if "DELETE" in call.args[0])
    assert delete.args[1][0] == row[1]
    assert len(list(tmp_path.glob("*.phbevents"))) == 1


def test_retention_archives_only_expired_rows_on_sql_server(sql_server, tmp_path, monkeypatch, archive_key):
    expired, recent = str(uuid4()), str(uuid4())
    with closing(pyodbc.connect(config.get_odbc_connection_string(), timeout=5)) as connection:
        cursor = connection.cursor()
        cursor.execute("SELECT TOP (0) * INTO #RetentionTest FROM dbo.EventLog;")
        cursor.execute("""
            INSERT INTO #RetentionTest (archive_id, event_time, category, level, event_code, source, message)
            VALUES (?, DATEADD(day, -40, SYSUTCDATETIME()), 'SYSTEM', 'INFO', 'ARCHIVE_TEST', 'app', 'expired'),
                   (?, SYSUTCDATETIME(), 'SYSTEM', 'INFO', 'ARCHIVE_TEST', 'app', 'recent');
        """, (expired, recent))
        connection.commit()

        class TempCursor:
            def execute(self, statement, *args):
                return cursor.execute(statement.replace("dbo.EventLog", "#RetentionTest"), *args)

            def fetchval(self):
                return cursor.fetchval()

        archive_connection = Mock()
        archive_connection.cursor.return_value = TempCursor()
        archive_connection.commit.side_effect = connection.commit
        monkeypatch.setattr(event_backup.pyodbc, "connect", Mock(return_value=archive_connection))

        archive, count = event_backup.archive_expired_events(tmp_path, 30)
        assert count == 1
        assert str(cursor.execute("SELECT archive_id FROM #RetentionTest;").fetchval()).lower() == recent
        assert event_backup.archive_expired_events(tmp_path, 30) is None

        restored = BytesIO()
        event_backup.decrypt_into(archive, b"E", restored)
        header, record = (json.loads(line) for line in restored.getvalue().splitlines())
        assert header == event_backup.HEADER
        assert record[1].lower() == expired
        assert record[12] == "expired"

        @contextmanager
        def temporary_log_cursor(*, skip_log):
            assert skip_log
            yield TempCursor()
            connection.commit()

        monkeypatch.setattr(event_backup, "get_cursor", temporary_log_cursor)
        assert event_backup.merge_event_archive(archive) == 1
        assert event_backup.merge_event_archive(archive) == 0
        assert cursor.execute("SELECT COUNT(*) FROM #RetentionTest;").fetchval() == 2
