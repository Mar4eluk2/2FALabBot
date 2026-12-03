"""
Менеджер соединений с базой данных MS SQL Server через pyodbc.
Использует строго параметризованные запросы и контекстные менеджеры для транзакций.
Настроены явные кодировки UTF-16LE (SQL_WCHAR) и UTF-8 (SQL_CHAR).
"""

from __future__ import annotations

import logging
from contextlib import contextmanager
from threading import Lock
from typing import Generator
import pyodbc

from app.config import config
from app.logging_ import log_db_event

_connection_status_lock = Lock()
_connection_failed = False


def _connection_state_changed(failed: bool) -> bool:
    global _connection_failed
    with _connection_status_lock:
        changed = _connection_failed != failed
        _connection_failed = failed
        return changed

class DatabaseError(Exception):
    """Исключение при работе с базой данных."""
    pass


@contextmanager
def get_connection(autocommit: bool = False, skip_log: bool = False) -> Generator[pyodbc.Connection, None, None]:
    """
    Контекстный менеджер подключения к MS SQL Server.
    
    В случае ошибки транзакция автоматически откатывается.
    При успешном завершении без autocommit выполняется commit().
    """
    conn_str = config.get_odbc_connection_string()
    conn = None
    try:
        conn = pyodbc.connect(conn_str, autocommit=autocommit)
        # Настройка корректного декодирования и кодирования кириллицы
        conn.setdecoding(pyodbc.SQL_CHAR, encoding="utf-8")
        conn.setdecoding(pyodbc.SQL_WCHAR, encoding="utf-16le")
        conn.setencoding(encoding="utf-16le")
        if not skip_log and _connection_state_changed(failed=False):
            log_db_event("DB_CONNECTION_RECOVERED", "Связь с БД восстановлена.", result="SUCCESS")
        yield conn
        if not autocommit:
            conn.commit()
    except pyodbc.Error as e:
        if conn and not autocommit:
            try:
                conn.rollback()
            except Exception:
                pass
        if not skip_log and (conn is not None or _connection_state_changed(failed=True)):
            code = "DB_CONNECT_FAILED" if conn is None else "SQL_ERROR"
            message = "Не удалось подключиться к БД." if conn is None else "Ошибка выполнения операции в БД."
            sqlstate = e.args[0] if e.args and isinstance(e.args[0], str) and len(e.args[0]) == 5 else None
            log_db_event(code, message, level=logging.ERROR, details={"sqlstate": sqlstate})
        raise DatabaseError(f"Ошибка СУБД: {e}") from e
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


@contextmanager
def get_cursor(autocommit: bool = False, skip_log: bool = False) -> Generator[pyodbc.Cursor, None, None]:
    """
    Удобный контекстный менеджер для получения курсора.
    """
    with get_connection(autocommit=autocommit, skip_log=skip_log) as conn:
        cursor = conn.cursor()
        try:
            yield cursor
        finally:
            cursor.close()


def test_connection() -> tuple[bool, str]:
    """
    Тестирует доступность базы данных MS SQL Server.
    Возвращает (success, message).
    """
    try:
        with get_cursor(autocommit=True, skip_log=True) as cursor:
            cursor.execute("SELECT 1 AS test")
            row = cursor.fetchone()
            if row and row[0] == 1:
                return True, "Соединение с MS SQL Server успешно установлено."
            log_db_event("DB_CONNECT_FAILED", "Неожиданный ответ сервера при проверке соединения", level=logging.ERROR)
            return False, "Неожиданный ответ сервера."
    except Exception:
        log_db_event("DB_CONNECT_FAILED", "Не удалось подключиться к MS SQL Server.", level=logging.ERROR)
        return False, "Не удалось подключиться к MS SQL Server."
