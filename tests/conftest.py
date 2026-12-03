"""
Фикстуры pytest для тестирования сценариев безопасности и RBAC.
"""

from __future__ import annotations

from contextlib import closing, contextmanager
from unittest.mock import Mock

import pyodbc
import pytest
from app.config import config
from app.services import UserSession


@pytest.fixture
def admin_session() -> UserSession:
    """Сессия с ролью 'admin'."""
    return UserSession(
        user_id=1,
        full_name="Тестовый Администратор",
        login="admin_test",
        role_name="admin",
        status="approved",
        telegram_chat_id=123456789,
        google_email="admin@example.com",
    )


@pytest.fixture
def pharmacist_session() -> UserSession:
    """Сессия с ролью 'pharmacist'."""
    return UserSession(
        user_id=2,
        full_name="Тестовый Фармацевт",
        login="pharm_test",
        role_name="pharmacist",
        status="approved",
        telegram_chat_id=987654321,
        google_email=None,
    )


@pytest.fixture
def reader_session() -> UserSession:
    """Сессия с ролью 'reader'."""
    return UserSession(
        user_id=3,
        full_name="Тестовый Читатель",
        login="reader_test",
        role_name="reader",
        status="approved",
        telegram_chat_id=None,
        google_email=None,
    )


@pytest.fixture(autouse=True)
def mock_audit_log(monkeypatch):
    """Изолирует юнит-тесты от попыток подключения к СУБД для логирования аудита."""
    monkeypatch.setattr("app.db.audit.AuditLogger.log", lambda *args, **kwargs: None)


@pytest.fixture(scope="session")
def sql_server():
    """Проверяет доступность SQL Server без записи тестовых событий."""
    try:
        with closing(pyodbc.connect(config.get_odbc_connection_string(), timeout=3)) as connection:
            connection.cursor().execute("SELECT 1;").fetchone()
    except pyodbc.Error:
        pytest.skip("Настроенный экземпляр SQL Server недоступен.")


@pytest.fixture(autouse=True)
def isolate_event_queue(request, monkeypatch, tmp_path):
    """Изолирует очередь тестов от журналов установленного приложения."""
    from app.services import event_log_service
    from collections import deque

    monkeypatch.setattr(event_log_service, "FALLBACK_DIR", tmp_path)
    monkeypatch.setattr(event_log_service, "FALLBACK_FILE", tmp_path / "fallback_events.jsonl")
    monkeypatch.setattr(event_log_service, "_memory_buffer", deque(maxlen=1000))
    monkeypatch.setattr(event_log_service, "_queue_error", None)

    if "sql_server" not in request.fixturenames:
        @contextmanager
        def cursor(**kwargs):
            yield Mock()

        monkeypatch.setattr(event_log_service, "get_cursor", cursor)

