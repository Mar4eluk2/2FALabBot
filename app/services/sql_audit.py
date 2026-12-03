"""Перенос метаданных SQL Server Audit в журнал событий приложения."""

from contextlib import closing
from datetime import datetime, timezone
import json
from itertools import groupby
from pathlib import Path
import sqlite3
from uuid import NAMESPACE_URL, uuid5

import pyodbc

from app.config import config
from app.security.backup_crypto import state_directory
from app.services import ServiceError

BATCH_SIZE = 500
_INTERNAL_CLIENTS = {"pharmacyis", "pharmacyis.audit", "pharmacyis.eventarchive", "pharmacyis.maintenance"}
_ACTION_LABELS = {
    "SL": "Чтение данных", "IN": "Добавление записей", "UP": "Изменение записей",
    "DL": "Удаление записей", "EX": "Вызов процедуры", "CR": "Создание объекта",
    "AL": "Изменение структуры", "DR": "Удаление объекта", "G": "Выдача разрешения",
    "D": "Запрет разрешения", "R": "Отзыв разрешения", "BA": "Резервное копирование",
    "RS": "Восстановление", "VW": "Просмотр определения объекта",
}
_OBJECT_LABELS = {
    "users": "Учётные записи", "roles": "Роли пользователей",
    "loginchallenges": "Запросы подтверждения входа", "recoverycodes": "Запросы восстановления",
    "telegramlinkcodes": "Привязка Telegram", "eventlog": "Журнал событий",
    "medicines": "Каталог препаратов", "stockbatches": "Партии на складе",
    "sales": "Продажи", "saleitems": "Позиции продаж", "customers": "Покупатели",
    "suppliers": "Поставщики", "categories": "Категории препаратов",
}


def _audit_event(row, ordinal: int):
    file, offset, sequence, event_time, action, allowed, login, schema, name, host, client, statement_hash = row
    action = action.strip()
    client_key = (client or "").strip().casefold()
    if client_key in _INTERNAL_CLIENTS:
        return None

    database = config.db_name
    qualified = ".".join(value for value in (schema, name) if value) or database
    object_key = (name or "").casefold()
    target = _OBJECT_LABELS.get(object_key, qualified) if (schema or "").casefold() == "dbo" else qualified
    label = _ACTION_LABELS.get(action, "Операция с объектом базы данных")
    via = "SSMS" if "sql server management studio" in client_key else client or "SQL-клиент"
    message = f"{label}: {target}. Клиент: {via}"
    if not allowed:
        message = f"Доступ запрещён. {message}"
    details = {"schema": schema, "object": name, "client": client, "permission_check_passed": bool(allowed)}
    if allowed and action == "SL" and statement_hash is not None:
        # Повторы одного запроса в пределах минуты объединяются даже на границе пакетов.
        minute = event_time.replace(second=0, microsecond=0)
        identity = (database, minute.isoformat(), login, host, client_key, schema, name, bytes(statement_hash).hex())
        key = "pharmacy-audit-read:" + json.dumps(identity, ensure_ascii=False)
        details["window_seconds"] = 60
    else:
        key = f"pharmacy-audit:{database}:{file}:{offset}:{sequence}"
        if ordinal:
            key += f":{ordinal}"
    return (str(uuid5(NAMESPACE_URL, key)), event_time, "INFO" if allowed else "WARNING",
            "SQL_" + action, None if allowed else "FAILURE", (login or "")[:100] or None,
            (host or "")[:100] or None, message[:500], json.dumps(details, ensure_ascii=False))


def _status_path() -> Path:
    return state_directory() / "sql-audit-status.sqlite3"


def _database_key() -> str:
    return f"{config.db_server.casefold()}/{config.db_name.casefold()}"


def read_import_status() -> tuple[datetime | None, bool]:
    path = _status_path()
    if not path.is_file():
        return None, False
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=1)) as state:
        row = state.execute("""
            SELECT last_success_utc, failed FROM audit_status WHERE database_key=?
        """, (_database_key(),)).fetchone()
    if row is None:
        return None, False
    return datetime.fromisoformat(row[0]) if row[0] else None, bool(row[1])


def update_import_status(*, failed: bool, successful_at: datetime | None) -> bool:
    path = _status_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    last_success = successful_at.astimezone(timezone.utc).isoformat() if successful_at else None
    with closing(sqlite3.connect(path, timeout=5)) as state, state:
        state.execute("BEGIN IMMEDIATE")
        state.execute("""
            CREATE TABLE IF NOT EXISTS audit_status (
                database_key TEXT PRIMARY KEY,
                last_success_utc TEXT,
                failed INTEGER NOT NULL
            )
        """)
        key = _database_key()
        previous = state.execute("SELECT last_success_utc, failed FROM audit_status WHERE database_key=?",
                                 (key,)).fetchone()
        if previous and previous[0] and (last_success is None or previous[0] > last_success):
            last_success = previous[0]
        state.execute("""
            INSERT INTO audit_status (database_key, last_success_utc, failed) VALUES (?, ?, ?)
            ON CONFLICT(database_key) DO UPDATE SET last_success_utc=excluded.last_success_utc,
                                                  failed=excluded.failed
        """, (key, last_success, int(failed)))
    return (bool(previous[1]) if previous else False) != failed


def import_sql_audit() -> int | None:
    connection_string = config.get_admin_connection_string(database=config.db_name, application_name="PharmacyIS.Audit")
    with closing(pyodbc.connect(connection_string, timeout=5)) as connection:
        cursor = connection.cursor()
        cursor.execute(f"USE [{config.db_name.replace(']', ']]')}]; SET NOCOUNT ON;")
        directory = cursor.execute("""
            SELECT TOP (1) log_file_path FROM sys.server_file_audits
            WHERE name=N'PharmacyIS_SQL' AND is_state_enabled=1;
        """).fetchval()
        if not directory:
            raise ServiceError("SQL Server Audit PharmacyIS_SQL выключен или недоступен.")
        lock = cursor.execute("""
            DECLARE @result int;
            EXEC @result=sys.sp_getapplock @Resource=N'PharmacyIS.SqlAuditImport',
                @LockMode=N'Exclusive', @LockTimeout=0;
            SELECT @result;
        """).fetchval()
        if lock < 0:
            if lock == -1:
                return None  # Другой импорт уже выполняется.
            raise ServiceError("Не удалось заблокировать курсор импорта SQL Server Audit.")
        checkpoint = cursor.execute("""
            SELECT file_name, record_offset FROM dbo.SqlAuditCheckpoint WHERE checkpoint_id=1;
        """).fetchone() or ("", -1)
        pattern = directory.rstrip("\\/") + "\\PharmacyIS_SQL_*.sqlaudit"
        initial_file, offset = checkpoint
        audit_query = """
            SELECT file_name, audit_file_offset, sequence_number, event_time, action_id, succeeded,
                session_server_principal_name, schema_name, object_name, host_name, application_name,
                HASHBYTES('SHA2_256', CONVERT(nvarchar(max), statement)) AS statement_hash
            FROM (
                SELECT TOP (?) WITH TIES * FROM sys.fn_get_audit_file(?, ?, ?)
                WHERE database_name=?
                ORDER BY file_name, audit_file_offset
            ) AS pending
            ORDER BY file_name, audit_file_offset, event_time, session_id, sequence_group_id, sequence_number,
                     action_id, schema_name, object_name, succeeded, statement_hash;
        """
        try:
            rows = cursor.execute(audit_query, BATCH_SIZE, pattern, initial_file or None,
                                  offset if initial_file else None, config.db_name).fetchall()
        except pyodbc.Error as exc:
            if not initial_file or "(33201)" not in str(exc):
                raise
            # If the native audit rotated past this checkpoint, process the retained files.
            rows = cursor.execute(audit_query, BATCH_SIZE, pattern, None, None, config.db_name).fetchall()
        numbered = ((number, row) for _, group in groupby(rows, key=lambda row: (row[0], row[1]))
                    for number, row in enumerate(group))
        for number, row in numbered:
            event = _audit_event(row, number)
            if event is None:
                continue
            cursor.execute("""
                DECLARE @archive_id uniqueidentifier = ?;
                IF NOT EXISTS (SELECT 1 FROM dbo.EventLog WITH (UPDLOCK, HOLDLOCK) WHERE archive_id=@archive_id)
                    INSERT dbo.EventLog (archive_id, event_time, category, level, event_code, result,
                        actor_login, source, host_name, message, details)
                    VALUES (@archive_id, ?, 'DATA', ?, ?, ?, ?, 'sql', ?, ?, ?);
            """, *event)
        if rows:
            latest_file, latest_offset, latest_sequence = rows[-1][:3]
            cursor.execute("""
                UPDATE dbo.SqlAuditCheckpoint SET file_name=?, record_offset=?, sequence_number=? WHERE checkpoint_id=1;
                IF @@ROWCOUNT=0 INSERT dbo.SqlAuditCheckpoint VALUES (1, ?, ?, ?);
            """, latest_file, latest_offset, latest_sequence, latest_file, latest_offset, latest_sequence)
        connection.commit()
    return len(rows)
