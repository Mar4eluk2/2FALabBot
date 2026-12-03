"""
Форматер записей журнала в соответствии с требованиями ЛР № 3:
- Одно событие = одна строка в кодировке UTF-8;
- Формат: YYYY-MM-DD HH:MM:SS | LEVEL | LOGGER | EVENT_CODE | user=<логин или -> | message;
- Удаление переносов строк (\r, \n) для защиты от подделки записей журнала (Log Injection / CWE-117).
"""

from __future__ import annotations

import logging
import time

from app.logging_.filters import mask_string


def sanitize_value(val: object) -> str:
    """Очищает строку от символов перевода строки и возвращает нормализованную строку."""
    if val is None:
        return "-"
    s = str(val)
    # Удаляем \r и заменяем \n на пробел
    s = s.replace("\r\n", " ").replace("\r", " ").replace("\n", " ").strip()
    return s if s else "-"


class StructuredLineFormatter(logging.Formatter):
    """
    Форматер структурированных однострочных сообщений.
    Гарантирует отсутствие переводов строк даже при логировании исключений (traceback).
    """

    def __init__(self, fmt: str | None = None, datefmt: str | None = "%Y-%m-%d %H:%M:%S"):
        super().__init__(fmt=fmt, datefmt=datefmt)

    def formatTime(self, record: logging.LogRecord, datefmt: str | None = None) -> str:
        ct = self.converter(record.created)
        dfmt = datefmt or "%Y-%m-%d %H:%M:%S"
        return time.strftime(dfmt, ct)

    def format(self, record: logging.LogRecord) -> str:
        # Дата и время события
        record_time = self.formatTime(record, self.datefmt)

        # Уровень логирования
        level_name = record.levelname

        # Имя логгера
        logger_name = sanitize_value(record.name)

        # Код события и пользователь из extra или атрибутов LogRecord
        event_code = sanitize_value(getattr(record, "event_code", "-"))
        user = sanitize_value(getattr(record, "user", "-"))

        # Основное сообщение
        msg = record.getMessage()
        if record.exc_info:
            if not record.exc_text:
                record.exc_text = self.formatException(record.exc_info)
        if record.exc_text:
            cleaned_exc = sanitize_value(record.exc_text)
            msg = f"{msg} | exc: {cleaned_exc}"
        if record.stack_info:
            cleaned_stack = sanitize_value(self.formatStack(record.stack_info))
            msg = f"{msg} | stack: {cleaned_stack}"

        clean_msg = sanitize_value(mask_string(msg))

        # Формат: YYYY-MM-DD HH:MM:SS | LEVEL | LOGGER | EVENT_CODE | user=<логин или -> | message
        line = f"{record_time} | {level_name} | {logger_name} | {event_code} | user={user} | {clean_msg}"

        # Финальная гарантия отсутствия \r и \n в возвращаемой строке
        return line.replace("\r", " ").replace("\n", " ")

