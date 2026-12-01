"""Резервные копии журнала событий и восстановление с объединением записей."""

from __future__ import annotations

from datetime import datetime, timezone
from io import BytesIO
import json
from pathlib import Path
from uuid import UUID, uuid4

from app.config import config
from app.db.connection import get_cursor
from app.security.backup_crypto import decrypt_into, encrypted_writer
from app.services import AccessDeniedError, UserSession
from app.services.event_log_service import log_event
from app.services.user_service import UserService

EVENT_FIELDS = (
    "log_id", "archive_id", "event_time", "category", "level", "event_code", "result", "user_id",
    "actor_login", "auth_method", "source", "host_name", "message", "details",
)
HEADER = ["PharmacyIS.EventLog", 1, list(EVENT_FIELDS)]


def write_event_archive(path: Path) -> int:
    count = 0
    with get_cursor(skip_log=True) as cursor, encrypted_writer(path, b"E") as output:
        output.write(json.dumps(HEADER).encode("utf-8") + b"\n")
        cursor.execute(f"SELECT {', '.join(EVENT_FIELDS)} FROM dbo.EventLog ORDER BY log_id;")
        for row in cursor:
            output.write(json.dumps(list(row), ensure_ascii=False, default=str).encode("utf-8") + b"\n")
            count += 1
    return count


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
