"""
Тесты подсистемы централизованного аудита и журналирования в БД (dbo.EventLog).
"""

from __future__ import annotations

import pytest

from app.services import AccessDeniedError, UserSession
from app.services.event_log_service import (
    EventLogService,
    log_event,
    sanitize_details,
    ALLOWED_SORT_COLUMNS,
)


def test_sanitize_details_masks_secrets():
    """Проверяет маскирование конфиденциальных полей в details."""
    raw = {
        "user": "ivanov",
        "password": "SuperSecretPassword123!",
        "auth_token": "eyJhbGciOi...",
        "otp_code": "123456",
        "nested": {
            "db_connection": "UID=sa;PWD=secret",
            "secret_key": "aabbccddeeff",
            "public_field": "visible_data",
        },
        "list_items": [
            {"user_hash": "argon2id$..."},
            {"item_name": "Aspirin"},
        ],
    }

    sanitized = sanitize_details(raw)
    assert sanitized["user"] == "ivanov"
    assert sanitized["password"] == "******"
    assert sanitized["auth_token"] == "******"
    assert sanitized["otp_code"] == "******"
    assert sanitized["nested"]["db_connection"] == "******"
    assert sanitized["nested"]["secret_key"] == "******"
    assert sanitized["nested"]["public_field"] == "visible_data"
    assert sanitized["list_items"][0]["user_hash"] == "******"
    assert sanitized["list_items"][1]["item_name"] == "Aspirin"


def test_log_event_inserts_into_database(sql_server):
    """Проверяет успешную вставку записи в dbo.EventLog."""
    test_msg = "Тестовая проверка вставки события через log_event"
    log_event(
        category="SYSTEM",
        event_code="APP_START",
        level="INFO",
        result="SUCCESS",
        actor_login="test_admin",
        message=test_msg,
        details={"test_key": "test_val"},
    )

    admin_session = UserSession(
        user_id=1,
        full_name="Администратор",
        login="admin",
        role_name="admin",
        status="approved",
    )

    items, total = EventLogService.query_events(
        caller=admin_session,
        search_query=test_msg,
    )
    assert total >= 1
    assert any(it["message"] == test_msg for it in items)


def test_event_log_rbac_permissions(sql_server):
    """Проверяет разграничение прав доступа к журналу событий в сервисном слое."""
    admin_session = UserSession(
        user_id=1,
        full_name="Администратор",
        login="admin",
        role_name="admin",
        status="approved",
    )
    pharm_session = UserSession(
        user_id=2,
        full_name="Фармацевт",
        login="pharmacist",
        role_name="pharmacist",
        status="approved",
    )
    reader_session = UserSession(
        user_id=3,
        full_name="Читатель",
        login="reader",
        role_name="reader",
        status="approved",
    )

    # 1. Reader получает AccessDeniedError
    with pytest.raises(AccessDeniedError):
        EventLogService.query_events(caller=reader_session)

    with pytest.raises(AccessDeniedError):
        EventLogService.query_events(caller=pharm_session)

    items_admin, total_admin = EventLogService.query_events(caller=admin_session)
    assert total_admin >= len(items_admin)


def test_sort_columns_whitelist():
    """Проверяет безопасность сортировки через whitelist полей."""
    assert "event_time" in ALLOWED_SORT_COLUMNS
    assert "category" in ALLOWED_SORT_COLUMNS
    assert "level" in ALLOWED_SORT_COLUMNS
    assert "sql_injection; DROP TABLE;" not in ALLOWED_SORT_COLUMNS

