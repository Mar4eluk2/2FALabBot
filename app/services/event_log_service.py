"""Централизованный аудит и восстановление событий после сбоя SQL Server."""

from __future__ import annotations

import collections
import datetime
import json
import os
import re
import socket
import sys
import threading
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any
from uuid import NAMESPACE_URL, uuid4, uuid5

from app.db.connection import get_cursor
from app.logging_.filters import mask_string
from app.services import AccessDeniedError, UserSession

APP_DIR = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parents[2]
FALLBACK_DIR = APP_DIR / "logs"
FALLBACK_FILE = FALLBACK_DIR / "fallback_events.jsonl"
QUEUE_BATCH_SIZE = 100
_memory_buffer: collections.deque[dict[str, Any]] = collections.deque(maxlen=1000)
_buffer_lock = threading.Lock()
_flush_lock = threading.Lock()
_local_state = threading.local()
_queue_error: str | None = None

_SECRET_FIELDS = {
    "pass", "pwd", "password", "passwd", "code", "otp", "token", "secret",
    "hash", "key", "connection", "authorization", "credential", "credentials",
    "challengeid", "linkcode", "recoverycode", "verificationcode", "clientsecret",
    "apikey", "accesskey", "accesstoken", "refreshtoken", "idtoken", "bottoken",
    "passwordhash", "connectionstring", "otpcode", "codeverifier",
}
_EVENT_FIELDS = (
    "event_time", "category", "level", "event_code", "result", "user_id",
    "actor_login", "auth_method", "source", "host_name", "message", "details",
)
ALLOWED_SORT_COLUMNS = {name: name for name in ("log_id", *_EVENT_FIELDS) if name != "details"}

_INSERT_EVENT = """
    EXEC dbo.sp_AppendEventLog @archive_id=?, @event_time=?, @category=?, @level=?,
        @event_code=?, @result=?, @user_id=?, @actor_login=?, @auth_method=?,
        @source=?, @host_name=?, @message=?, @details=?;
"""


def _is_secret_field(key: str) -> bool:
    if key in {"event_code", "reason_code", "error_code"}:
        return False
    words = re.findall(r"[a-z0-9]+", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key).lower())
    return "".join(words) in _SECRET_FIELDS or any(word in _SECRET_FIELDS for word in words)


def sanitize_details(data: Any) -> Any:
    if isinstance(data, dict):
        return {mask_string(str(key)): "******" if _is_secret_field(str(key)) else sanitize_details(value)
                for key, value in data.items()}
    if isinstance(data, (list, tuple)):
        return [sanitize_details(item) for item in data]
    return mask_string(data) if isinstance(data, str) else data


def _clean_text(value: Any, limit: int) -> str:
    return mask_string(str(value if value is not None else "")).replace("\r", " ").replace("\n", " ").strip()[:limit]


def _clean_details(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            value = _clean_text(value, 1000)
    if not isinstance(value, (dict, list, tuple)):
        value = {"value": _clean_text(value, 1000)}
    return json.dumps(sanitize_details(value), ensure_ascii=False, default=lambda item: _clean_text(item, 1000))


def _insert_event(cursor, event: dict[str, Any]) -> None:
    event_time = datetime.datetime.fromisoformat(event["event_time"])
    if event_time.tzinfo is not None:
        event_time = event_time.astimezone(datetime.timezone.utc).replace(tzinfo=None)
    fields = dict(event, event_time=event_time)
    cursor.execute(_INSERT_EVENT, (event["archive_id"], *(fields.get(key) for key in _EVENT_FIELDS)))


def _queue_directory() -> Path:
    return FALLBACK_DIR / "event_queue"


def _report_queue_error(message: str) -> None:
    global _queue_error
    if _queue_error == message:
        return
    _queue_error = message
    if sys.stderr is not None:
        sys.stderr.write(f"EventLog: {message}\n")


def _save_pending_event(event: dict[str, Any]) -> Path:
    directory = _queue_directory()
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / f"{event['archive_id']}.json"
    with NamedTemporaryFile(dir=directory, mode="w", encoding="utf-8", suffix=".tmp", delete=False) as output:
        temporary = Path(output.name)
        try:
            json.dump(event, output, ensure_ascii=False)
            output.flush()
            os.fsync(output.fileno())
            output.close()
            temporary.replace(target)
        finally:
            output.close()
            temporary.unlink(missing_ok=True)
    return target


def _remove_from_memory(archive_ids) -> None:
    with _buffer_lock:
        remaining = [event for event in _memory_buffer if event["archive_id"] not in archive_ids]
        _memory_buffer.clear()
        _memory_buffer.extend(remaining)


def _restore_legacy_queue(directory: Path) -> None:
    if FALLBACK_FILE.is_file():
        directory.mkdir(parents=True, exist_ok=True)
        try:
            FALLBACK_FILE.replace(directory / f"legacy-{uuid4()}.jsonl")
        except FileNotFoundError:
            pass  # Другой процесс уже переместил файл.
    for path in directory.glob("legacy-*.jsonl"):
        malformed = False
        try:
            with path.open("rb") as source:
                for number, line in enumerate(source, 1):
                    if not line.strip():
                        continue
                    try:
                        event = json.loads(line.decode("utf-8"))
                        if not isinstance(event, dict):
                            raise ValueError("Expected an event object")
                        datetime.datetime.fromisoformat(event["event_time"])
                        event["event_code"] = _clean_text(event["event_code"], 50)
                        event["message"] = _clean_text(event.get("message"), 500)
                        event["actor_login"] = _clean_text(event.get("actor_login"), 100) or None
                        event["details"] = _clean_details(event.get("details"))
                        event["archive_id"] = str(uuid5(NAMESPACE_URL, f"pharmacy-event:{path.name}:{number}"))
                    except (ValueError, TypeError, KeyError):
                        malformed = True
                        continue
                    _save_pending_event(event)
            if malformed:
                path.replace(path.with_suffix(".quarantine"))
                _report_queue_error("Некоторые старые записи журнала перемещены в карантин.")
            else:
                path.unlink(missing_ok=True)
        except FileNotFoundError:
            if path.exists():
                raise


def flush_fallback_events() -> int:
    """Переносит события пакетами, удаляя из очереди только после коммита."""
    global _queue_error
    if not _flush_lock.acquire(blocking=False):
        return 0
    try:
        directory = _queue_directory()
        _restore_legacy_queue(directory)
        pending: dict[str, tuple[dict[str, Any], Path | None]] = {}
        with _buffer_lock:
            in_memory = list(_memory_buffer)[:QUEUE_BATCH_SIZE]
        persisted = set()
        for event in in_memory:
            archive_id = event["archive_id"]
            try:
                path = _save_pending_event(event)
            except OSError:
                path = None
            else:
                persisted.add(archive_id)
            pending[archive_id] = event, path
        if persisted:
            _remove_from_memory(persisted)
        for path in sorted(directory.glob("*.json"))[:QUEUE_BATCH_SIZE]:
            try:
                event = json.loads(path.read_text(encoding="utf-8"))
                if event["archive_id"] != path.stem:
                    raise ValueError("Unexpected event identifier")
                datetime.datetime.fromisoformat(event["event_time"])
            except FileNotFoundError:
                continue
            except (ValueError, KeyError, TypeError):
                try:
                    path.replace(path.with_suffix(".quarantine"))
                except FileNotFoundError:
                    continue
                _report_queue_error("Повреждённая запись журнала перемещена в карантин.")
                continue
            pending[event["archive_id"]] = event, path
        if pending:
            with get_cursor(skip_log=True) as cursor:
                for event, _ in pending.values():
                    _insert_event(cursor, event)
            _remove_from_memory(pending)
            for _, path in pending.values():
                if path is not None:
                    path.unlink(missing_ok=True)
        _queue_error = None
        return len(pending)
    except Exception:
        _report_queue_error("Не удалось перенести аварийные события. Очередь сохранена для повторной попытки.")
        return 0
    finally:
        _flush_lock.release()


def fallback_status() -> dict[str, Any]:
    with _buffer_lock:
        in_memory = len(_memory_buffer)
    directory = _queue_directory()
    files = list(directory.glob("*.json")) + list(directory.glob("legacy-*.jsonl"))
    if FALLBACK_FILE.is_file():
        files.append(FALLBACK_FILE)
    timestamps = []
    for path in files:
        try:
            timestamps.append(path.stat().st_mtime)
        except FileNotFoundError:
            continue
    with _buffer_lock:
        if _memory_buffer:
            timestamps.append(datetime.datetime.fromisoformat(_memory_buffer[0]["event_time"]).timestamp())
    oldest = datetime.datetime.fromtimestamp(min(timestamps), datetime.timezone.utc) if timestamps else None
    return {"pending_files": len(files), "in_memory": in_memory, "oldest": oldest,
            "quarantined": sum(1 for _ in directory.glob("*.quarantine")), "error": _queue_error}


def log_event(
    category: str,
    event_code: str,
    level: str = "INFO",
    result: str | None = None,
    user: str | int | UserSession | None = None,
    message: str = "",
    details: dict[str, Any] | str | None = None,
    actor_login: str | None = None,
    auth_method: str | None = None,
    source: str = "app",
    user_id: int | None = None,
) -> None:
    if getattr(_local_state, "in_log_event", False):
        return
    _local_state.in_log_event = True
    try:
        category = (category or "SYSTEM").upper()
        level = (level or "INFO").upper()
        source = (source or "app").lower()
        result = result.upper() if result else None
        auth_method = auth_method.lower() if auth_method else None
        if isinstance(user, UserSession):
            user_id = user.user_id
            actor_login = actor_login or user.login
        elif isinstance(user, int):
            user_id = user
        elif isinstance(user, str) and user != "-":
            actor_login = actor_login or user
        event = {
            "archive_id": str(uuid4()),
            "event_time": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "category": category if category in {"SYSTEM", "AUTH", "ACCESS", "USER_ACTION", "DATA", "BACKUP"} else "SYSTEM",
            "level": level if level in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"} else "INFO",
            "event_code": _clean_text(event_code, 50),
            "result": result if result in {"SUCCESS", "FAILURE"} else None,
            "user_id": user_id,
            "actor_login": _clean_text(actor_login, 100) or None,
            "auth_method": auth_method if auth_method in {"password", "telegram", "google"} else None,
            "source": source if source in {"app", "bot"} else "app",
            "host_name": _clean_text(socket.gethostname(), 100),
            "message": _clean_text(message, 500),
            "details": _clean_details(details),
        }
        try:
            with get_cursor(skip_log=True) as cursor:
                _insert_event(cursor, event)
        except Exception:
            try:
                _save_pending_event(event)
            except OSError:
                with _buffer_lock:
                    full = len(_memory_buffer) == _memory_buffer.maxlen
                    _memory_buffer.append(event)
                _report_queue_error("Память переполнена, самое старое событие потеряно." if full
                                    else "Файл очереди недоступен. Событие временно сохранено в памяти.")
    except Exception:
        _report_queue_error("Не удалось подготовить событие для записи.")
    finally:
        _local_state.in_log_event = False


class EventLogService:
    """Чтение, фильтрация и серверная пагинация журнала."""

    @classmethod
    def query_events(
        cls,
        caller: UserSession,
        page: int = 1,
        page_size: int = 200,
        sort_by: str = "event_time",
        sort_dir: str = "DESC",
        time_from: datetime.datetime | None = None,
        time_to: datetime.datetime | None = None,
        category: str | None = None,
        level: str | None = None,
        event_code: str | None = None,
        actor_login: str | None = None,
        result: str | None = None,
        auth_method: str | None = None,
        search_query: str | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        if caller.role_name != "admin":
            log_event("ACCESS", "ACCESS_DENIED", "WARNING", "FAILURE", caller,
                      "Отказано в просмотре журнала событий.", details={"action": "view_event_log"})
            raise AccessDeniedError("Для просмотра журнала событий требуются права администратора.")

        sort_column = ALLOWED_SORT_COLUMNS.get(sort_by.lower(), "event_time")
        direction = "ASC" if sort_dir.upper() == "ASC" else "DESC"
        order = f"{sort_column} {direction}"
        if sort_column != "log_id":
            order += f", log_id {direction}"

        conditions: list[str] = []
        params: list[Any] = []
        for expression, value in (("event_time >= ?", time_from), ("event_time <= ?", time_to),
                                  ("category = ?", category), ("level = ?", level),
                                  ("event_code = ?", event_code.strip() if event_code else None)):
            if value and (expression not in ("category = ?", "level = ?") or value != "ALL"):
                conditions.append(expression)
                params.append(value)
        for column, value in (("result", result), ("auth_method", auth_method)):
            if value == "NULL":
                conditions.append(f"{column} IS NULL")
            elif value and value != "ALL":
                conditions.append(f"{column} = ?")
                params.append(value)
        if actor_login and actor_login.strip():
            conditions.append("actor_login LIKE ?")
            params.append(f"%{actor_login.strip()}%")
        if search_query and search_query.strip():
            conditions.append("(message LIKE ? OR details LIKE ?)")
            params.extend([f"%{search_query.strip()}%"] * 2)
        where = " WHERE " + " AND ".join(conditions) if conditions else ""
        with get_cursor() as cursor:
            cursor.execute(f"SELECT COUNT(*) FROM dbo.EventLog{where};", tuple(params))
            total = cursor.fetchone()[0]
            cursor.execute(f"""
                SELECT log_id, event_time, category, level, event_code, result, user_id, actor_login,
                       auth_method, source, host_name, message, details
                FROM dbo.EventLog{where} ORDER BY {order}
                OFFSET ? ROWS FETCH NEXT ? ROWS ONLY;
            """, (*params, max(0, page - 1) * page_size, page_size))
            columns = [column[0] for column in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()], total

    @classmethod
    def detect_security_incidents(cls, caller: UserSession, hours: int = 24) -> dict[str, Any]:
        if caller.role_name != "admin":
            raise AccessDeniedError("Анализ инцидентов ИБ доступен только администратору.")
        since_utc = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=hours)
        with get_cursor() as cursor:
            cursor.execute("""
                SELECT actor_login, COUNT(*) AS cnt FROM dbo.EventLog
                WHERE event_time >= ? AND event_code IN ('LOGIN_FAILED', 'GOOGLE_LOGIN_FAILED')
                    AND result = 'FAILURE' AND actor_login IS NOT NULL
                GROUP BY actor_login HAVING COUNT(*) >= 3 ORDER BY cnt DESC;
            """, (since_utc,))
            suspects = [{"actor": row[0], "attempts": int(row[1])} for row in cursor.fetchall()]
            cursor.execute("""
                SELECT COUNT(CASE WHEN event_code = 'ACCOUNT_LOCKED' THEN 1 END),
                       COUNT(CASE WHEN event_code = 'ACCESS_DENIED' THEN 1 END),
                       COUNT(CASE WHEN event_code = 'INTEGRITY_VIOLATION' OR level = 'CRITICAL' THEN 1 END)
                FROM dbo.EventLog WHERE event_time >= ?;
            """, (since_utc,))
            locked, denied, critical = map(int, cursor.fetchone())
            cursor.execute("""
                SELECT TOP 15 event_time, level, event_code, ISNULL(actor_login, '-') AS actor_login, message
                FROM dbo.EventLog WHERE event_time >= ? AND (
                    event_code IN ('LOGIN_FAILED', 'GOOGLE_LOGIN_FAILED', 'ACCOUNT_LOCKED', 'ACCESS_DENIED',
                                   'INTEGRITY_VIOLATION', 'RESTORE_FAILED', 'SESSION_TIMEOUT')
                    OR level = 'CRITICAL'
                ) ORDER BY event_time DESC, log_id DESC;
            """, (since_utc,))
            keys = ("event_time", "level", "event_code", "actor_login", "message")
            recent = [dict(zip(keys, row)) for row in cursor.fetchall()]
        return {"hours": hours, "has_alerts": bool(suspects or locked or denied or critical),
                "bruteforce_suspects": suspects, "locked_count": locked, "access_denied_count": denied,
                "critical_count": critical, "recent_incidents": recent}
