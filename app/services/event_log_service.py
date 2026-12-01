"""
Сервис централизованного журналирования событий в БД (EventLog).
Реализует:
- Единую точку записи событий log_event с параметризованным INSERT;
- Рекурсивную санитизацию секретов в поле details;
- Fallback-буферизацию в память (до 1000 записей) и в logs/fallback_events.jsonl при недоступности БД;
- Сброс аварийного буфера при восстановлении связи с БД;
- Серверную пагинацию (по 200 строк), безопасную сортировку по whitelist и фильтрацию с проверкой прав RBAC.
"""

from __future__ import annotations

import collections
import datetime
import json
import logging
import os
import sys
import threading
from pathlib import Path
from typing import Any

from app.db.connection import get_cursor
from app.services import AccessDeniedError, UserSession

logger = logging.getLogger(__name__)

# Папка и путь к аварийному журналу
FALLBACK_DIR = Path("logs")
FALLBACK_FILE = FALLBACK_DIR / "fallback_events.jsonl"

# Буфер в памяти (до 1000 записей)
_memory_buffer: collections.deque[dict[str, Any]] = collections.deque(maxlen=1000)
_buffer_lock = threading.Lock()
_local_state = threading.local()

# Ключевые слова для маскирования секретов
SENSITIVE_KEY_SUBSTRINGS = (
    "password", "pass", "pwd",
    "code", "otp",
    "token", "secret",
    "hash", "key",
    "connection",
)

# Белый список столбцов для сортировки (SQL Injection Prevention)
ALLOWED_SORT_COLUMNS: dict[str, str] = {
    "log_id": "log_id",
    "event_time": "event_time",
    "category": "category",
    "level": "level",
    "event_code": "event_code",
    "result": "result",
    "user_id": "user_id",
    "actor_login": "actor_login",
    "auth_method": "auth_method",
    "source": "source",
    "host_name": "host_name",
    "message": "message",
}


def sanitize_details(data: Any) -> Any:
    """
    Рекурсивно санитизирует словарь/список, заменяя значения конфиденциальных ключей на '******'.
    """
    if isinstance(data, dict):
        sanitized: dict[str, Any] = {}
        for k, v in data.items():
            k_lower = str(k).lower()
            if any(sub in k_lower for sub in SENSITIVE_KEY_SUBSTRINGS):
                sanitized[k] = "******"
            else:
                sanitized[k] = sanitize_details(v)
        return sanitized
    elif isinstance(data, list):
        return [sanitize_details(item) for item in data]
    elif isinstance(data, tuple):
        return [sanitize_details(item) for item in data]
    return data


def _append_to_fallback_file(entry: dict[str, Any]) -> None:
    """Дописывает запись в аварийный JSONL-файл."""
    try:
        FALLBACK_DIR.mkdir(parents=True, exist_ok=True)
        line = json.dumps(entry, ensure_ascii=False, default=str)
        with open(FALLBACK_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception as e:
        sys.stderr.write(f"[EventLog fallback file error] {e}\n")


def flush_fallback_events() -> int:
    """
    Переносит накопленные аварийные события из файла и буфера памяти в базу данных.
    Возвращает количество успешно вставленных записей.
    """
    with _buffer_lock:
        events_to_flush: list[dict[str, Any]] = []

        # 1. Читаем из файла
        if FALLBACK_FILE.is_file():
            try:
                with open(FALLBACK_FILE, "r", encoding="utf-8") as f:
                    for line in f:
                        line_str = line.strip()
                        if line_str:
                            try:
                                events_to_flush.append(json.loads(line_str))
                            except Exception:
                                pass
            except Exception as e:
                logger.warning("Ошибка чтения fallback_events.jsonl: %s", e)

        # 2. Если в файле было пусто, берем из буфера памяти
        if not events_to_flush and _memory_buffer:
            events_to_flush = list(_memory_buffer)

        if not events_to_flush:
            return 0

        flushed_count = 0
        try:
            with get_cursor(autocommit=True, skip_log=True) as cursor:
                insert_sql = """
                INSERT INTO dbo.EventLog (
                    event_time, category, level, event_code, result,
                    user_id, actor_login, auth_method, source, host_name,
                    message, details
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """
                for ev in events_to_flush:
                    ev_time = ev.get("event_time")
                    cursor.execute(
                        insert_sql,
                        (
                            ev_time,
                            ev.get("category"),
                            ev.get("level"),
                            ev.get("event_code"),
                            ev.get("result"),
                            ev.get("user_id"),
                            ev.get("actor_login"),
                            ev.get("auth_method"),
                            ev.get("source", "app"),
                            ev.get("host_name"),
                            ev.get("message", "")[:500],
                            ev.get("details"),
                        ),
                    )
                    flushed_count += 1

            # Очищаем память и удаляем файл после успешной вставки всех записей
            _memory_buffer.clear()
            if FALLBACK_FILE.is_file():
                try:
                    FALLBACK_FILE.unlink()
                except Exception:
                    # Если файл заблокирован, просто усекаем его
                    with open(FALLBACK_FILE, "w", encoding="utf-8") as f:
                        pass
            logger.info("Успешно сброшено %d аварийных событий в EventLog", flushed_count)
        except Exception as e:
            logger.warning("Не удалось сбросить fallback-события в БД (связь еще не восстановлена): %s", e)

        return flushed_count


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
    """
    Единая точка журналирования событий в БД.
    
    Гарантии безопасности:
    - Параметризованный INSERT;
    - Никогда не выбрасывает исключение в вызывающий код;
    - Маскирование секретов в details;
    - Обрезка message до 500 символов;
    - Автоматическая буферизация в память и logs/fallback_events.jsonl при недоступности БД.
    """
    if getattr(_local_state, "in_log_event", False):
        return

    _local_state.in_log_event = True
    try:
        # 1. Нормализация категории и уровня
        category = (category or "SYSTEM").upper()
        if category not in ("SYSTEM", "AUTH", "ACCESS", "USER_ACTION", "DATA", "BACKUP"):
            category = "SYSTEM"

        level = (level or "INFO").upper()
        if level not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
            level = "INFO"

        if result:
            result = result.upper()
            if result not in ("SUCCESS", "FAILURE"):
                result = None

        if auth_method:
            auth_method = auth_method.lower()
            if auth_method not in ("password", "telegram", "google"):
                auth_method = None

        source = (source or "app").lower()
        if source not in ("app", "bot"):
            source = "app"

        # 2. Извлечение user_id и actor_login
        resolved_user_id: int | None = user_id
        resolved_login: str | None = actor_login

        if isinstance(user, UserSession):
            resolved_user_id = user.user_id
            if not resolved_login:
                resolved_login = user.login
        elif isinstance(user, int):
            resolved_user_id = user
        elif isinstance(user, str) and user and user != "-":
            if not resolved_login:
                resolved_login = user

        if resolved_login and len(resolved_login) > 100:
            resolved_login = resolved_login[:100]

        # 3. Санитизация и усечение message
        clean_message = str(message or "")
        clean_message = clean_message.replace("\r", " ").replace("\n", " ").strip()
        if len(clean_message) > 500:
            clean_message = clean_message[:500]

        # 4. Санитизация details и сериализация в валидный JSON
        json_details: str | None = None
        if details is not None:
            try:
                if isinstance(details, str):
                    try:
                        parsed = json.loads(details)
                        sanitized = sanitize_details(parsed)
                        json_details = json.dumps(sanitized, ensure_ascii=False)
                    except Exception:
                        sanitized = {"raw_details": details[:1000]}
                        json_details = json.dumps(sanitized, ensure_ascii=False)
                elif isinstance(details, (dict, list)):
                    sanitized = sanitize_details(details)
                    json_details = json.dumps(sanitized, ensure_ascii=False)
                else:
                    json_details = json.dumps({"value": str(details)}, ensure_ascii=False)
            except Exception:
                json_details = json.dumps({"error": "Failed to serialize details"}, ensure_ascii=False)

        # 5. Попытка записи в базу данных
        sql = """
        INSERT INTO dbo.EventLog (
            event_time, category, level, event_code, result,
            user_id, actor_login, auth_method, source, host_name,
            message, details
        ) VALUES (SYSUTCDATETIME(), ?, ?, ?, ?, ?, ?, ?, ?, HOST_NAME(), ?, ?);
        """
        params = (
            category,
            level,
            event_code[:50],
            result,
            resolved_user_id,
            resolved_login,
            auth_method,
            source,
            clean_message,
            json_details,
        )

        with get_cursor(autocommit=True, skip_log=True) as cursor:
            cursor.execute(sql, params)

        # Если в буфере были аварийные записи, пробуем сбросить их
        if _memory_buffer or (FALLBACK_FILE.is_file() and FALLBACK_FILE.stat().st_size > 0):
            flush_fallback_events()

    except Exception as db_err:
        # База данных недоступна — сохраняем событие в аварийный буфер и fallback файл
        try:
            fallback_entry = {
                "event_time": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "category": category,
                "level": level,
                "event_code": event_code,
                "result": result,
                "user_id": resolved_user_id,
                "actor_login": resolved_login,
                "auth_method": auth_method,
                "source": source,
                "host_name": os.environ.get("COMPUTERNAME", "UNKNOWN"),
                "message": clean_message,
                "details": json_details,
            }
            with _buffer_lock:
                _memory_buffer.append(fallback_entry)
            _append_to_fallback_file(fallback_entry)
        except Exception as fb_err:
            sys.stderr.write(f"[CRITICAL: Fallback storage failure] {fb_err} (orig db error: {db_err})\n")
    finally:
        _local_state.in_log_event = False


class EventLogService:
    """Сервис чтения, фильтрации и пагинации журнала событий."""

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
        """
        Выполняет выборку событий журнала с серверной пагинацией и фильтрами.
        
        Просмотр доступен только администраторам.

        Возвращает:
            (список_записей, общее_число_записей)
        """
        # 1. Проверка прав RBAC в сервисном слое
        if caller.role_name != "admin":
            log_event(
                category="ACCESS",
                event_code="ACCESS_DENIED",
                level="WARNING",
                result="FAILURE",
                user=caller,
                message=f"Отказ в доступе к журналу событий пользователю с ролью '{caller.role_name}'",
            )
            raise AccessDeniedError("Для просмотра журнала событий требуются права администратора.")

        # 2. Валидация сортировки (whitelist)
        safe_sort_col = ALLOWED_SORT_COLUMNS.get(sort_by.lower(), "event_time")
        safe_sort_dir = "ASC" if sort_dir.upper() == "ASC" else "DESC"

        # 3. Формирование WHERE условий и параметров
        conditions: list[str] = []
        params: list[Any] = []

        if time_from:
            conditions.append("event_time >= ?")
            params.append(time_from)

        if time_to:
            conditions.append("event_time <= ?")
            params.append(time_to)

        if category and category != "ALL":
            conditions.append("category = ?")
            params.append(category)

        if level and level != "ALL":
            conditions.append("level = ?")
            params.append(level)

        if event_code and event_code.strip():
            conditions.append("event_code = ?")
            params.append(event_code.strip())

        if actor_login and actor_login.strip():
            conditions.append("actor_login LIKE ?")
            params.append(f"%{actor_login.strip()}%")

        if result and result != "ALL":
            if result == "NULL":
                conditions.append("result IS NULL")
            else:
                conditions.append("result = ?")
                params.append(result)

        if auth_method and auth_method != "ALL":
            if auth_method == "NULL":
                conditions.append("auth_method IS NULL")
            else:
                conditions.append("auth_method = ?")
                params.append(auth_method)

        if search_query and search_query.strip():
            conditions.append("(message LIKE ? OR details LIKE ?)")
            p = f"%{search_query.strip()}%"
            params.extend([p, p])

        where_clause = " WHERE " + " AND ".join(conditions) if conditions else ""

        # 4. Подсчет общего количества записей (COUNT)
        count_sql = f"SELECT COUNT(*) FROM dbo.EventLog{where_clause};"

        with get_cursor() as cursor:
            cursor.execute(count_sql, tuple(params))
            total_count = cursor.fetchone()[0]

            # 5. Выборка данных
            offset = max(0, (page - 1) * page_size)
            data_sql = f"""
            SELECT log_id, event_time, category, level, event_code, result,
                   user_id, actor_login, auth_method, source, host_name,
                   message, details
            FROM dbo.EventLog
            {where_clause}
            ORDER BY {safe_sort_col} {safe_sort_dir}
            OFFSET ? ROWS FETCH NEXT ? ROWS ONLY;
            """
            query_params = list(params) + [offset, page_size]
            cursor.execute(data_sql, tuple(query_params))

            columns = [col[0] for col in cursor.description]
            rows = cursor.fetchall()
            items = [dict(zip(columns, row)) for row in rows]

        return items, total_count

    @classmethod
    def detect_security_incidents(cls, caller: UserSession, hours: int = 24) -> dict[str, Any]:
        """
        Мини-SIEM: анализирует события за последние `hours` часов и выявляет инциденты ИБ:
        - серии неудачных входов (брутфорс / подбор пароля);
        - блокировки аккаунтов (ACCOUNT_LOCKED);
        - отказы в доступе (ACCESS_DENIED);
        - нарушения целостности (INTEGRITY_VIOLATION) и критические ошибки.
        Доступно только роли admin.
        """
        if caller.role_name != "admin":
            raise AccessDeniedError("Анализ инцидентов ИБ доступен только администратору.")

        since_utc = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=hours)

        with get_cursor() as cursor:
            # 1. Подозрительные серии неудачных входов (>= 3 попыток)
            cursor.execute(
                """
                SELECT ISNULL(actor_login, '-') AS actor, COUNT(*) AS cnt
                FROM dbo.EventLog
                WHERE event_time >= ? AND event_code IN ('LOGIN_FAILED', 'GOOGLE_LOGIN_FAILED')
                GROUP BY ISNULL(actor_login, '-')
                HAVING COUNT(*) >= 3
                ORDER BY cnt DESC;
                """,
                (since_utc,),
            )
            bruteforce_suspects = [{"actor": r[0], "attempts": int(r[1])} for r in cursor.fetchall()]

            # 2. Блокировки аккаунтов
            cursor.execute(
                """
                SELECT COUNT(*) FROM dbo.EventLog
                WHERE event_time >= ? AND event_code = 'ACCOUNT_LOCKED';
                """,
                (since_utc,),
            )
            locked_count = int(cursor.fetchone()[0])

            # 3. Отказы в доступе
            cursor.execute(
                """
                SELECT COUNT(*) FROM dbo.EventLog
                WHERE event_time >= ? AND event_code = 'ACCESS_DENIED';
                """,
                (since_utc,),
            )
            access_denied_count = int(cursor.fetchone()[0])

            # 4. Нарушения целостности и критические события
            cursor.execute(
                """
                SELECT COUNT(*) FROM dbo.EventLog
                WHERE event_time >= ? AND (event_code = 'INTEGRITY_VIOLATION' OR level = 'CRITICAL');
                """,
                (since_utc,),
            )
            critical_count = int(cursor.fetchone()[0])

            # 5. Последние 15 инцидентов (WARNING/ERROR/CRITICAL)
            cursor.execute(
                """
                SELECT TOP 15 event_time, level, event_code, ISNULL(actor_login, '-') AS actor_login, message
                FROM dbo.EventLog
                WHERE event_time >= ? AND (
                    event_code IN ('LOGIN_FAILED', 'GOOGLE_LOGIN_FAILED', 'ACCOUNT_LOCKED', 'ACCESS_DENIED', 'INTEGRITY_VIOLATION', 'RESTORE_FAILED', 'SESSION_TIMEOUT')
                    OR level = 'CRITICAL'
                )
                ORDER BY event_time DESC;
                """,
                (since_utc,),
            )
            recent_incidents = [
                {
                    "event_time": r[0],
                    "level": r[1],
                    "event_code": r[2],
                    "actor_login": r[3],
                    "message": r[4],
                }
                for r in cursor.fetchall()
            ]

        has_alerts = bool(bruteforce_suspects or locked_count > 0 or access_denied_count > 0 or critical_count > 0)
        return {
            "hours": hours,
            "has_alerts": has_alerts,
            "bruteforce_suspects": bruteforce_suspects,
            "locked_count": locked_count,
            "access_denied_count": access_denied_count,
            "critical_count": critical_count,
            "recent_incidents": recent_incidents,
        }
