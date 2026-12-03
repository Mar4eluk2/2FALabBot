"""Проверки отказов аварийной очереди и семантики событий аудита."""

from contextlib import contextmanager
import datetime
import json
import logging
from unittest.mock import Mock

import pytest

from app.db import connection
from app.logging_ import DatabaseLogHandler, get_default_config, log_auth_event, setup_logging
from app.services import AuthenticationError, auth_service, event_log_service as audit, user_service


class AuditDatabase:
    """Двойник БД с транзакциями и уникальным archive_id."""

    def __init__(self):
        self.events = {}
        self.online = False
        self.uncertain_commit = False
        self.interrupt_after = None

    @contextmanager
    def cursor(self, *, skip_log, autocommit=False):
        assert skip_log and not autocommit
        if not self.online:
            raise OSError("offline")
        pending = {}

        def execute(sql, params):
            assert "sp_AppendEventLog" in sql
            if len(pending) == self.interrupt_after:
                raise OSError("interrupted")
            pending[params[0]] = dict(zip(audit._EVENT_FIELDS, params[1:], strict=True))

        yield Mock(execute=execute)
        for archive_id, event in pending.items():
            self.events.setdefault(archive_id, event)
        if self.uncertain_commit:
            raise OSError("commit response lost")


@pytest.fixture
def database(monkeypatch):
    database = AuditDatabase()
    monkeypatch.setattr(audit, "get_cursor", database.cursor)
    return database


def test_replay_preserves_memory_only_events_and_rolls_back_interrupted_batch(database, monkeypatch):
    audit.log_event("SYSTEM", "DISK")
    save = audit._save_pending_event
    with monkeypatch.context() as unavailable:
        unavailable.setattr(audit, "_save_pending_event", Mock(side_effect=OSError("disk offline")))
        audit.log_event("SYSTEM", "MEMORY")
    assert audit._save_pending_event is save
    assert audit.fallback_status()["pending_files"] == 1
    assert audit.fallback_status()["in_memory"] == 1

    database.online = True
    database.interrupt_after = 1
    assert audit.flush_fallback_events() == 0
    assert database.events == {}
    assert audit.fallback_status()["pending_files"] == 2
    assert audit.fallback_status()["in_memory"] == 0

    database.interrupt_after = None
    assert audit.flush_fallback_events() == 2
    assert {event["event_code"] for event in database.events.values()} == {"DISK", "MEMORY"}
    assert audit.flush_fallback_events() == 0
    assert audit.fallback_status()["pending_files"] == audit.fallback_status()["in_memory"] == 0


def test_retry_after_uncertain_commit_preserves_id_and_occurrence_time(database):
    database.online = True
    database.uncertain_commit = True
    audit.log_event("SYSTEM", "UNCERTAIN")
    archive_id, event = next(iter(database.events.items()))
    queued = json.loads(next(audit._queue_directory().glob("*.json")).read_text(encoding="utf-8"))
    assert queued["archive_id"] == archive_id
    assert datetime.datetime.fromisoformat(queued["event_time"]).replace(tzinfo=None) == event["event_time"]

    database.uncertain_commit = False
    assert audit.flush_fallback_events() == 1
    assert list(database.events) == [archive_id]
    assert not list(audit._queue_directory().glob("*.json"))


def test_masks_secrets_before_disk_and_database_and_keeps_safe_codes(database):
    audit.log_event("AUTH", "TEST", actor_login="token=syntheticActor", message='PWD={long private password}; code=778811',
                    details={"nested": [{"accessToken": "syntheticToken", "event_code": "LOGIN_FAILED",
                                         "error": "Authorization: Bearer syntheticHeader",
                                         "url": "https://syntheticUser:syntheticPass@example.test"}]})
    file = next(audit._queue_directory().glob("*.json"))
    raw = file.read_text(encoding="utf-8")
    for secret in ("syntheticActor", "long private password", "778811", "syntheticToken",
                   "syntheticHeader", "syntheticUser", "syntheticPass"):
        assert secret not in raw
    assert "LOGIN_FAILED" in raw

    database.online = True
    assert audit.flush_fallback_events() == 1
    event = next(iter(database.events.values()))
    assert event["actor_login"] == "token=******"
    assert "long private password" not in event["message"]
    nested = json.loads(event["details"])["nested"][0]
    assert nested["accessToken"] == "******"
    assert nested["event_code"] == "LOGIN_FAILED"


def test_transfers_valid_legacy_entries_and_quarantines_malformed_ones(database):
    when = datetime.datetime.now(datetime.timezone.utc).isoformat()
    audit.FALLBACK_FILE.write_text(
        json.dumps({"event_time": when, "category": "SYSTEM", "level": "INFO", "event_code": "LEGACY",
                    "source": "app", "message": "password=syntheticLegacy"}) + "\n{incomplete\n", encoding="utf-8",
    )
    database.online = True
    assert audit.flush_fallback_events() == 1
    event = next(iter(database.events.values()))
    assert event["event_code"] == "LEGACY"
    assert event["message"] == "password=******"
    assert audit.fallback_status()["quarantined"] == 1
    assert audit.flush_fallback_events() == 0


def test_unknown_login_emits_one_failed_event(monkeypatch):
    cursor = Mock()
    cursor.fetchone.return_value = None

    @contextmanager
    def get_cursor():
        yield cursor

    write = Mock()
    monkeypatch.setattr(auth_service, "get_cursor", get_cursor)
    monkeypatch.setattr(auth_service, "log_event", write)
    with pytest.raises(AuthenticationError):
        auth_service.AuthService.initiate_login("unknown", "synthetic")
    write.assert_called_once()
    assert write.call_args.args == ("AUTH", "LOGIN_FAILED", "WARNING", "FAILURE")
    assert write.call_args.kwargs["details"]["reason"] == "unknown_login"


def test_role_change_has_one_successful_event_with_correct_actor(monkeypatch, admin_session):
    cursor = Mock()
    cursor.fetchone.side_effect = [(3,), ("target-login", "reader", "approved")]

    @contextmanager
    def get_cursor():
        yield cursor

    write = Mock()
    monkeypatch.setattr(user_service, "get_cursor", get_cursor)
    monkeypatch.setattr(user_service, "log_event", write)
    user_service.UserService.change_user_role(admin_session, 42, "pharmacist")
    write.assert_called_once()
    assert write.call_args.args == ("ACCESS", "ROLE_CHANGED")
    assert write.call_args.kwargs["result"] == "SUCCESS"
    assert write.call_args.kwargs["user"] is admin_session
    assert write.call_args.kwargs["details"]["target_user_id"] == 42


def test_warning_without_explicit_result_does_not_claim_success(monkeypatch):
    write = Mock()
    monkeypatch.setattr(audit, "log_event", write)
    log_auth_event("CHECK_WARNING", "tester", "Warning", level=logging.WARNING)
    assert write.call_args.kwargs["result"] is None


def test_repeated_setup_does_not_duplicate_database_handler(monkeypatch, tmp_path):
    path = tmp_path / "logging.json"
    path.write_text('{"file_logging_enabled": false}', encoding="utf-8")
    loggers = [logging.getLogger(name) for name in ("", "app", "auth", "access", "db")]
    for logger in loggers:
        monkeypatch.setattr(logger, "handlers", [])
        if logger.name != "root":
            monkeypatch.setattr(logger, "propagate", True)
    write = Mock()
    monkeypatch.setattr(audit, "log_event", write)
    setup_logging(str(path), str(tmp_path))
    setup_logging(str(path), str(tmp_path))
    logging.getLogger("app.bot").error("Bot diagnostic")
    write.assert_called_once()
    assert write.call_args.kwargs["source"] == "bot"
    assert sum(isinstance(handler, DatabaseLogHandler) for logger in loggers for handler in logger.handlers) == 1


def test_enabled_file_logging_routes_messages_and_can_be_disabled(tmp_path):
    path = tmp_path / "logging.json"
    config = get_default_config()
    path.write_text(json.dumps(dict(config, file_logging_enabled=True)), encoding="utf-8")
    setup_logging(str(path), str(tmp_path), prefix="bot_")
    logging.getLogger("auth").info("file check")
    assert "file check" in (tmp_path / "bot_auth.log").read_text(encoding="utf-8")
    assert (tmp_path / "bot_error.log").is_file()

    path.write_text(json.dumps(dict(config, file_logging_enabled=False)), encoding="utf-8")
    setup_logging(str(path), str(tmp_path), prefix="bot_")
    logging.getLogger("auth").info("disabled file check")
    assert "disabled file check" not in (tmp_path / "bot_auth.log").read_text(encoding="utf-8")


def test_connection_logs_only_outage_and_recovery(monkeypatch):
    error = connection.pyodbc.Error("08001", "private driver message")
    connect = Mock(side_effect=[Mock(), error, error, Mock(), Mock()])
    write = Mock()
    monkeypatch.setattr(connection.pyodbc, "connect", connect)
    monkeypatch.setattr(connection, "_connection_failed", False)
    monkeypatch.setattr(connection, "log_db_event", write)

    with connection.get_connection():
        pass
    for _ in range(2):
        with pytest.raises(connection.DatabaseError), connection.get_connection():
            pass
    for _ in range(2):
        with connection.get_connection():
            pass
    assert [call.args[0] for call in write.call_args_list] == ["DB_CONNECT_FAILED", "DB_CONNECTION_RECOVERED"]
    assert write.call_args_list[0].kwargs["details"] == {"sqlstate": "08001"}
    assert "private driver message" not in str(write.call_args_list)
