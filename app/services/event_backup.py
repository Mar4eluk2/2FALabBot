"""Резервные копии журнала событий и восстановление с объединением записей."""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from uuid import UUID, uuid4

import pyodbc

from app.config import config
from app.db.connection import get_cursor
from app.security.backup_crypto import decrypt_into, encrypted_writer
from app.services import AccessDeniedError, ServiceError, UserSession
from app.services.event_log_service import log_event
from app.services.user_service import UserService

EVENT_FIELDS = (
    "log_id", "archive_id", "event_time", "category", "level", "event_code", "result", "user_id",
    "actor_login", "auth_method", "source", "host_name", "message", "details",
)
HEADER = ["PharmacyIS.EventLog", 1, list(EVENT_FIELDS)]
RETENTION_BATCH_SIZE = 500
MAX_RETENTION_DAYS = 3650


def _archive_lines(rows):
    yield json.dumps(HEADER).encode("utf-8") + b"\n"
    for row in rows:
        yield json.dumps(list(row), ensure_ascii=False, default=str).encode("utf-8") + b"\n"


def write_event_archive(path: Path) -> int:
    with get_cursor(skip_log=True) as cursor, encrypted_writer(path, b"E") as output:
        cursor.execute(f"SELECT {', '.join(EVENT_FIELDS)} FROM dbo.EventLog ORDER BY log_id;")
        for line_number, line in enumerate(_archive_lines(cursor)):
            output.write(line)
    return line_number


def archive_expired_events(directory: Path, days: int) -> tuple[Path, int] | None:
    """Перемещает одну проверенную партию в зашифрованный архив."""
    if type(days) is not int or not 1 <= days <= MAX_RETENTION_DAYS:
        raise ServiceError("Некорректный срок хранения журнала.")
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)
    connection_string = config.get_admin_connection_string(database=config.db_name,
                                                          application_name="PharmacyIS.EventArchive")
    with closing(pyodbc.connect(connection_string, timeout=5)) as connection:
        cursor = connection.cursor()
        database = config.db_name.replace("]", "]]")
        cursor.execute(f"USE [{database}]; SET NOCOUNT ON; SET XACT_ABORT ON; SET LOCK_TIMEOUT 15000;")
        rows = cursor.execute(f"""
            SELECT TOP (?) {', '.join(EVENT_FIELDS)}
            FROM dbo.EventLog WITH (UPDLOCK, ROWLOCK)
            WHERE event_time < ?
            ORDER BY event_time, log_id;
        """, RETENTION_BATCH_SIZE, cutoff).fetchall()
        if not rows:
            return None

        # Тот же снимок после сбоя использует уже опубликованный архив.
        payload = b"".join(_archive_lines(rows))
        digest = sha256(payload).hexdigest()[:32]
        path = directory / f"events_auto_{digest}.phbevents"
        if not path.exists():
            try:
                with encrypted_writer(path, b"E") as output:
                    output.write(payload)
            except FileExistsError:
                pass

        with BytesIO() as verified:
            decrypt_into(path, b"E", verified)
            if verified.getbuffer() != payload:
                raise ServiceError("Архив журнала не совпадает с выбранными для архивации записями.")

        ids = tuple(str(row[1]) for row in rows)
        placeholders = ", ".join("?" for _ in ids)
        deleted = cursor.execute(f"""
            DELETE FROM dbo.EventLog WHERE archive_id IN ({placeholders}) AND event_time < ?;
            SELECT @@ROWCOUNT;
        """, (*ids, cutoff)).fetchval()
        if deleted != len(rows):
            raise ServiceError("Количество архивированных записей не совпало. Изменения отменены.")
        connection.commit()
    return path, deleted


def merge_event_archive(path: Path, *, match_legacy: bool = False) -> int:
    # Before writing to SQL Server, authenticate the whole archive.
    payload = BytesIO()
    decrypt_into(path, b"E", payload)
    payload.seek(0)
    if json.loads(payload.readline()) != HEADER:
        raise ValueError("Неподдерживаемая версия копии журнала событий.")

    count = 0
    with get_cursor(skip_log=True) as cursor:
        for line in payload:
            old_id, archive_id, event_time, category, level, code, result, user_id, login, auth, source, host, message, details = json.loads(line)
            archive_id = str(UUID(archive_id))
            event_time = datetime.fromisoformat(event_time)
            cursor.execute(
                """
                SET NOCOUNT ON;
                DECLARE @archive_id uniqueidentifier = ?;
                DECLARE @user_id int = ?;
                DECLARE @event_time datetime2(3) = ?;
                DECLARE @category nvarchar(20) = ?;
                DECLARE @code nvarchar(50) = ?;
                DECLARE @message nvarchar(500) = ?;
                IF NOT EXISTS (SELECT 1 FROM dbo.EventLog WITH (UPDLOCK, HOLDLOCK) WHERE archive_id=@archive_id)
                    AND (?=0 OR NOT EXISTS (SELECT 1 FROM dbo.EventLog WHERE log_id=? AND event_time=@event_time
                                              AND category=@category AND event_code=@code AND message=@message))
                BEGIN
                    INSERT dbo.EventLog (archive_id, event_time, category, level, event_code, result,
                        user_id, actor_login, auth_method, source, host_name, message, details)
                    VALUES (@archive_id, @event_time, @category, ?, @code, ?,
                        (SELECT user_id FROM dbo.Users WHERE user_id=@user_id AND login=?), ?, ?, ?, ?, @message, ?);
                    SELECT 1;
                END
                ELSE SELECT 0;
                """,
                archive_id, user_id, event_time, category, code, message, int(match_legacy), old_id,
                level, result, login, login, auth, source, host, details,
            )
            count += cursor.fetchval()
    return count


class EventBackupService:
    @staticmethod
    def create(caller: UserSession) -> Path:
        if caller.role_name != "admin":
            raise AccessDeniedError("Резервное копирование журнала доступно администратору.")
        directory = Path(config.backup_dir).resolve()
        directory.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        path = directory / f"events_{stamp}_{uuid4().hex[:8]}.phbevents"
        try:
            count = write_event_archive(path)
        except Exception:
            log_event("BACKUP", "EVENT_BACKUP_FAILED", "ERROR", "FAILURE", caller,
                      "Не удалось создать зашифрованную копию журнала событий.")
            raise
        log_event("BACKUP", "EVENT_BACKUP_CREATED", result="SUCCESS", user=caller,
                  message="Создана зашифрованная копия журнала событий.",
                  details={"file_name": path.name, "events": count})
        return path

    @staticmethod
    def restore(caller: UserSession, path: str, password: str) -> int:
        UserService.verify_admin_password(caller, password)
        try:
            count = merge_event_archive(Path(path))
        except Exception:
            log_event("BACKUP", "EVENT_RESTORE_FAILED", "ERROR", "FAILURE", caller,
                      "Не удалось восстановить журнал из зашифрованной копии.")
            raise
        log_event("BACKUP", "EVENT_RESTORED", result="SUCCESS", user=caller,
                  message="Журнал событий объединён с резервной копией.", details={"events_added": count})
        return count
