"""
Менеджер соединений с базой данных MS SQL Server через pyodbc.
Использует строго параметризованные запросы и контекстные менеджеры для транзакций.
Настроены явные кодировки UTF-16LE (SQL_WCHAR) и UTF-8 (SQL_CHAR).
"""

from __future__ import annotations

import logging
from contextlib import contextmanager
from typing import Generator
import pyodbc

from app.config import config
from app.logging_ import log_db_event

logger = logging.getLogger(__name__)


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
        if not skip_log:
            log_db_event("DB_CONNECT_OK", f"Подключение к базе данных {config.db_name} успешно установлено", level=logging.DEBUG)
        yield conn
        if not autocommit:
            conn.commit()
    except pyodbc.Error as e:
        if conn and not autocommit:
            try:
                conn.rollback()
            except Exception:
                pass
        err_msg = str(e)
        if not skip_log:
            if conn is None:
                log_db_event("DB_CONNECT_FAILED", f"Ошибка подключения к БД: {err_msg}", level=logging.ERROR)
            else:
                log_db_event("SQL_ERROR", f"Ошибка выполнения SQL: {err_msg}", level=logging.ERROR)
        logger.error("Ошибка базы данных MS SQL Server: %s", err_msg)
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
        with get_cursor(autocommit=True) as cursor:
            cursor.execute("SELECT 1 AS test")
            row = cursor.fetchone()
            if row and row[0] == 1:
                log_db_event("DB_CONNECT_OK", "Тестовая проверка соединения с MS SQL Server прошла успешно", level=logging.INFO)
                return True, "Соединение с MS SQL Server успешно установлено."
            log_db_event("DB_CONNECT_FAILED", "Неожиданный ответ сервера при проверке соединения", level=logging.ERROR)
            return False, "Неожиданный ответ сервера."
    except Exception as e:
        log_db_event("DB_CONNECT_FAILED", f"Не удалось подключиться к MS SQL Server: {e}", level=logging.ERROR)
        return False, f"Не удалось подключиться к MS SQL Server: {e}"
