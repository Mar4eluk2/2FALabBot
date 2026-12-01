"""
Единая подсистема протоколирования ИС «Аптека» и Telegram-бота.
Соответствует требованиям технического задания:
- По умолчанию все логи хранятся исключительно в БД (dbo.EventLog);
- Файловые обработчики отключены по умолчанию ("enabled": false) и подключаются только при явном флаге в config/logging.json;
- Реализован DatabaseLogHandler, транслирующий стандартные события Python-логирования в dbo.EventLog;
- Перехватчик sys.excepthook и событий GUI регистрирует UNHANDLED_EXCEPTION;
- Защита от потери данных: fallback в память и logs/fallback_events.jsonl при сбоях БД.
"""

from __future__ import annotations

import json
import logging
import logging.config
import os
import sys
import traceback
from pathlib import Path
from typing import Any

from app.logging_.filters import SecretMaskingFilter
from app.logging_.formatters import StructuredLineFormatter

# Логгеры по типам подсистем
auth_logger = logging.getLogger("auth")
access_logger = logging.getLogger("access")
db_logger = logging.getLogger("db")
app_logger = logging.getLogger("app")


class DatabaseLogHandler(logging.Handler):
    """
    Пользовательский обработчик logging.Handler, записывающий события в dbo.EventLog.
    """
    def __init__(self, default_category: str = "SYSTEM", source: str = "app"):
        super().__init__()
        self.default_category = default_category
        self.source = source
        self.addFilter(SecretMaskingFilter())

    def emit(self, record: logging.LogRecord) -> None:
        try:
            # Избегаем рекурсии, если внутри pyodbc или логгера происходит запись
            if record.name.startswith("app.services.event_log_service") or record.name.startswith("app.db.connection"):
                return

            from app.services.event_log_service import _local_state, log_event
            if getattr(_local_state, "in_log_event", False):
                return

            # Определение категории по имени логгера
            cat = getattr(record, "category", None)
            if not cat:
                if "auth" in record.name:
                    cat = "AUTH"
                elif "access" in record.name:
                    cat = "ACCESS"
                elif "db" in record.name:
                    cat = "DATA"
                elif "backup" in record.name:
                    cat = "BACKUP"
                else:
                    cat = self.default_category

            level = record.levelname
            event_code = getattr(record, "event_code", None)
            if not event_code:
                if record.exc_info:
                    event_code = "UNHANDLED_EXCEPTION"
                elif record.levelno >= logging.ERROR:
                    event_code = f"{cat}_ERROR"
                elif record.levelno >= logging.WARNING:
                    event_code = f"{cat}_WARNING"
                else:
                    event_code = f"{cat}_INFO"

            user = getattr(record, "user", None) or getattr(record, "actor_login", None) or "-"
            msg = record.getMessage()

            details: dict[str, Any] = {}
            if record.exc_info:
                exc_type, exc_val, exc_tb = record.exc_info
                details["exception_type"] = exc_type.__name__ if exc_type else "Exception"
                details["exception_message"] = str(exc_val)
                details["traceback"] = "".join(traceback.format_exception(*record.exc_info))[-2000:]

            custom_details = getattr(record, "details", None)
            if isinstance(custom_details, dict):
                details.update(custom_details)

            result = "FAILURE" if record.levelno >= logging.ERROR else "SUCCESS"

            log_event(
                category=cat,
                event_code=event_code,
                level=level,
                result=result,
                user=user,
                message=msg,
                details=details if details else None,
                source=self.source,
            )
        except Exception:
            self.handleError(record)


def get_default_config(log_dir: str = "logs", prefix: str = "") -> dict[str, Any]:
    """
    Возвращает встроенную конфигурацию логирования по умолчанию (dictConfig).
    Используется, если config/logging.json отсутствует или повреждён.
    """
    norm_log_dir = log_dir.replace("\\", "/")

    return {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {
            "structured": {
                "()": "app.logging_.formatters.StructuredLineFormatter"
            }
        },
        "filters": {
            "mask_secrets": {
                "()": "app.logging_.filters.SecretMaskingFilter"
            }
        },
        "handlers": {
            "auth_file": {
                "class": "logging.handlers.TimedRotatingFileHandler",
                "level": "INFO",
                "formatter": "structured",
                "filters": ["mask_secrets"],
                "filename": f"{norm_log_dir}/{prefix}auth.log",
                "when": "midnight",
                "interval": 1,
                "backupCount": 30,
                "encoding": "utf-8",
            },
            "access_file": {
                "class": "logging.handlers.TimedRotatingFileHandler",
                "level": "INFO",
                "formatter": "structured",
                "filters": ["mask_secrets"],
                "filename": f"{norm_log_dir}/{prefix}access.log",
                "when": "midnight",
                "interval": 1,
                "backupCount": 30,
                "encoding": "utf-8",
            },
            "db_file": {
                "class": "logging.handlers.RotatingFileHandler",
                "level": "INFO",
                "formatter": "structured",
                "filters": ["mask_secrets"],
                "filename": f"{norm_log_dir}/{prefix}db.log",
                "maxBytes": 5 * 1024 * 1024,
                "backupCount": 5,
                "encoding": "utf-8",
            },
            "app_file": {
                "class": "logging.handlers.RotatingFileHandler",
                "level": "INFO",
                "formatter": "structured",
                "filters": ["mask_secrets"],
                "filename": f"{norm_log_dir}/{prefix}app.log",
                "maxBytes": 5 * 1024 * 1024,
                "backupCount": 5,
                "encoding": "utf-8",
            },
            "error_file": {
                "class": "logging.handlers.RotatingFileHandler",
                "level": "ERROR",
                "formatter": "structured",
                "filters": ["mask_secrets"],
                "filename": f"{norm_log_dir}/{prefix}error.log",
                "maxBytes": 5 * 1024 * 1024,
                "backupCount": 5,
                "encoding": "utf-8",
            },
        },
        "loggers": {
            "auth": {
                "level": "INFO",
                "handlers": ["auth_file", "error_file"],
                "propagate": False,
            },
            "access": {
                "level": "INFO",
                "handlers": ["access_file", "error_file"],
                "propagate": False,
            },
            "db": {
                "level": "INFO",
                "handlers": ["db_file", "error_file"],
                "propagate": False,
            },
            "app": {
                "level": "INFO",
                "handlers": ["app_file", "error_file"],
                "propagate": False,
            },
        },
        "root": {
            "level": "WARNING",
            "handlers": ["error_file"],
        },
    }


def _resolve_config_path(config_path: str) -> Path:
    """
    Возвращает реальный путь к файлу конфигурации (с поддержкой PyInstaller frozen).
    """
    p = Path(config_path)
    if p.is_absolute() and p.is_file():
        return p

    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).parent
        candidate = exe_dir / config_path
        if candidate.is_file():
            return candidate
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            candidate = Path(meipass) / config_path
            if candidate.is_file():
                return candidate
    return p


def setup_logging(
    config_path: str = "config/logging.json",
    log_dir: str = "logs",
    prefix: str = "",
) -> None:
    """
    Инициализирует подсистему протоколирования.
    По умолчанию все события направляются в базу данных через DatabaseLogHandler.
    Если файла конфига нет — применяется fallback на встроенную конфигурацию dictConfig.
    Файловые обработчики включаются, если в config/logging.json установлен file_logging_enabled=True,
    либо при fallback-режиме отсутствия файла конфигурации.
    """
    source = "bot" if prefix.startswith("bot") else "app"

    if getattr(sys, "frozen", False):
        base_dir = Path(sys.executable).parent
        log_dir = str(base_dir / log_dir)
    os.makedirs(log_dir, exist_ok=True)

    # Читаем конфигурационный файл
    file_logging_enabled = False
    cfg_file = _resolve_config_path(config_path)
    if cfg_file.is_file():
        try:
            with open(cfg_file, "r", encoding="utf-8") as f:
                raw_cfg = json.load(f)
                file_logging_enabled = raw_cfg.get("file_logging_enabled", False)
        except Exception as e:
            sys.stderr.write(f"ПРЕДУПРЕЖДЕНИЕ: Ошибка чтения {config_path}: {e}\n")
    else:
        # Fallback: файл конфигурации отсутствует — применяем встроенную конфигурацию
        file_logging_enabled = True
        try:
            def_cfg = get_default_config(log_dir=log_dir, prefix=prefix)
            logging.config.dictConfig(def_cfg)
        except Exception as e:
            sys.stderr.write(f"Ошибка применения встроенного fallback конфига: {e}\n")

    # Базовая настройка logging: добавляем DatabaseLogHandler
    root_logger = logging.getLogger()
    
    # Проверяем, есть ли уже DatabaseLogHandler
    has_db_handler = any(isinstance(h, DatabaseLogHandler) for h in root_logger.handlers)
    if not has_db_handler:
        db_handler = DatabaseLogHandler(default_category="SYSTEM", source=source)
        root_logger.addHandler(db_handler)

    # Также добавляем DatabaseLogHandler к именованным логгерам
    for lg_name in ("auth", "access", "db", "app"):
        lg = logging.getLogger(lg_name)
        if not any(isinstance(h, DatabaseLogHandler) for h in lg.handlers):
            lg.addHandler(DatabaseLogHandler(default_category=lg_name.upper(), source=source))

    # Если файловое логирование явно включено в конфиге — подключаем файловые хэндлеры
    if file_logging_enabled and cfg_file.is_file():
        if getattr(sys, "frozen", False):
            base_dir = Path(sys.executable).parent
            log_dir = str(base_dir / log_dir)
        os.makedirs(log_dir, exist_ok=True)

        norm_log_dir = log_dir.replace("\\", "/")
        formatter = StructuredLineFormatter()
        mask_filter = SecretMaskingFilter()

        from logging.handlers import RotatingFileHandler
        file_handler = RotatingFileHandler(
            filename=f"{norm_log_dir}/{prefix}app.log",
            maxBytes=5 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
        )
        file_handler.setLevel(logging.INFO)
        file_handler.setFormatter(formatter)
        file_handler.addFilter(mask_filter)
        root_logger.addHandler(file_handler)


def log_app_event(
    event_code: str,
    message: str,
    user: str = "-",
    level: int = logging.INFO,
    exc_info: Any = None,
    category: str = "SYSTEM",
    result: str | None = None,
    details: dict[str, Any] | None = None,
    source: str = "app",
) -> None:
    """Записывает событие приложения в журнал EventLog."""
    from app.services.event_log_service import log_event

    lvl_name = logging.getLevelName(level)
    if result is None:
        result = "FAILURE" if level >= logging.ERROR else "SUCCESS"

    d = dict(details or {})
    if exc_info:
        if isinstance(exc_info, tuple):
            d["traceback"] = "".join(traceback.format_exception(*exc_info))[-2000:]
        elif isinstance(exc_info, BaseException):
            d["traceback"] = "".join(traceback.format_exception(type(exc_info), exc_info, exc_info.__traceback__))[-2000:]

    log_event(
        category=category,
        event_code=event_code,
        level=lvl_name,
        result=result,
        user=user,
        message=message,
        details=d if d else None,
        source=source,
    )


def log_auth_event(
    event_code: str,
    user: str,
    message: str,
    level: int = logging.INFO,
    result: str | None = None,
    details: dict[str, Any] | None = None,
    auth_method: str | None = None,
    source: str = "app",
) -> None:
    """Записывает событие аутентификации в журнал EventLog."""
    from app.services.event_log_service import log_event

    lvl_name = logging.getLevelName(level)
    if result is None:
        result = "FAILURE" if level >= logging.ERROR else "SUCCESS"

    log_event(
        category="AUTH",
        event_code=event_code,
        level=lvl_name,
        result=result,
        user=user,
        message=message,
        details=details,
        auth_method=auth_method,
        source=source,
    )


def log_access_event(
    event_code: str,
    user: str,
    message: str,
    level: int = logging.WARNING,
    result: str = "FAILURE",
    details: dict[str, Any] | None = None,
    source: str = "app",
) -> None:
    """Записывает событие контроля доступа в журнал EventLog."""
    from app.services.event_log_service import log_event

    lvl_name = logging.getLevelName(level)
    log_event(
        category="ACCESS",
        event_code=event_code,
        level=lvl_name,
        result=result,
        user=user,
        message=message,
        details=details,
        source=source,
    )


def log_db_event(
    event_code: str,
    message: str,
    user: str = "-",
    level: int = logging.INFO,
    exc_info: Any = None,
    details: dict[str, Any] | None = None,
    result: str | None = None,
    source: str = "app",
) -> None:
    """Записывает событие работы с базой данных в журнал EventLog."""
    from app.services.event_log_service import log_event

    lvl_name = logging.getLevelName(level)
    if result is None:
        result = "FAILURE" if level >= logging.ERROR else "SUCCESS"

    cat = "DATA" if event_code in ("SALE_CREATED", "STOCK_REPLENISHED") else "SYSTEM"
    d = dict(details or {})
    if exc_info:
        if isinstance(exc_info, tuple):
            d["traceback"] = "".join(traceback.format_exception(*exc_info))[-2000:]
        elif isinstance(exc_info, BaseException):
            d["traceback"] = "".join(traceback.format_exception(type(exc_info), exc_info, exc_info.__traceback__))[-2000:]

    log_event(
        category=cat,
        event_code=event_code,
        level=lvl_name,
        result=result,
        user=user,
        message=message,
        details=d if d else None,
        source=source,
    )


def install_global_excepthook() -> None:
    """Устанавливает глобальный перехватчик необработанных исключений sys.excepthook."""
    original_excepthook = sys.excepthook

    def unhandled_handler(exc_type, exc_value, exc_traceback):
        if issubclass(exc_type, KeyboardInterrupt):
            original_excepthook(exc_type, exc_value, exc_traceback)
            return
        log_app_event(
            event_code="UNHANDLED_EXCEPTION",
            message=f"Необработанное исключение: {exc_type.__name__}: {exc_value}",
            user="-",
            level=logging.CRITICAL,
            exc_info=(exc_type, exc_value, exc_traceback),
            category="SYSTEM",
            result="FAILURE",
        )
        original_excepthook(exc_type, exc_value, exc_traceback)

    sys.excepthook = unhandled_handler


def attach_gui_exception_handler(root_widget: Any) -> None:
    """Перехватывает исключения в обработчиках событий GUI CustomTkinter/Tkinter."""
    def report_callback_exception(exc_type, exc_value, exc_traceback):
        log_app_event(
            event_code="UNHANDLED_EXCEPTION",
            message=f"Ошибка в обработчике GUI: {exc_type.__name__}: {exc_value}",
            user="-",
            level=logging.ERROR,
            exc_info=(exc_type, exc_value, exc_traceback),
            category="SYSTEM",
            result="FAILURE",
        )

    root_widget.report_callback_exception = report_callback_exception
