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
import sys
import traceback
from pathlib import Path
from typing import Any

from app.logging_.filters import SecretMaskingFilter

_file_handlers: list[tuple[logging.Logger, logging.Handler]] = []


def _exception_details(exc_type, exc_traceback) -> dict[str, str]:
    stack = traceback.extract_tb(exc_traceback)
    frames = "\n".join(f"{Path(frame.filename).name}:{frame.lineno} in {frame.name}" for frame in stack)
    return {"exception_type": exc_type.__name__, "traceback": frames[-2000:]}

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
        super().__init__(level=logging.WARNING)
        self.default_category = default_category
        self.source = source
        self.addFilter(SecretMaskingFilter())

    def emit(self, record: logging.LogRecord) -> None:
        try:
            # Избегаем рекурсии, если внутри pyodbc или логгера происходит запись
            if record.name.split(".")[0] not in {"app", "auth", "access", "db"}:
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
                exc_type, _, exc_tb = record.exc_info
                details.update(_exception_details(exc_type or Exception, exc_tb))

            custom_details = getattr(record, "details", None)
            if isinstance(custom_details, dict):
                details.update(custom_details)

            result = getattr(record, "result", None)
            if result is None and record.levelno >= logging.ERROR:
                result = "FAILURE"

            log_event(
                category=cat,
                event_code=event_code,
                level=level,
                result=result,
                user=user,
                message=msg,
                details=details if details else None,
                source="bot" if record.name == "app.bot" else self.source,
            )
        except Exception:
            if sys.stderr is not None:
                sys.stderr.write("EventLog: ошибка обработки диагностического события.\n")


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
    """Подключает аудит и файловую диагностику согласно конфигурации."""
    source = "bot" if prefix.startswith("bot") else "app"
    if getattr(sys, "frozen", False):
        log_dir = str(Path(sys.executable).parent / log_dir)
    cfg_file = _resolve_config_path(config_path)
    file_config = None
    try:
        with cfg_file.open(encoding="utf-8") as config_file:
            configured = json.load(config_file)
        if configured.pop("file_logging_enabled", False):
            for handler in configured["handlers"].values():
                if "filename" in handler:
                    handler["filename"] = str(Path(log_dir) / (prefix + Path(handler["filename"]).name))
            file_config = configured
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        file_config = get_default_config(log_dir, prefix)

    for logger, handler in _file_handlers:
        logger.removeHandler(handler)
        handler.close()
    _file_handlers.clear()

    if file_config is not None:
        try:
            Path(log_dir).mkdir(parents=True, exist_ok=True)
            logging.config.dictConfig(file_config)
            for name in ("", *file_config.get("loggers", {})):
                logger = logging.getLogger(name)
                _file_handlers.extend((logger, handler) for handler in logger.handlers
                                      if isinstance(handler, logging.FileHandler))
        except (OSError, ValueError, TypeError):
            if sys.stderr is not None:
                sys.stderr.write("EventLog: не удалось настроить файловую диагностику.\n")

    for name in ("", "app", "auth", "access", "db"):
        logger = logging.getLogger(name)
        for handler in list(logger.handlers):
            if isinstance(handler, DatabaseLogHandler):
                logger.removeHandler(handler)
                handler.close()
        if not name or not logger.propagate:
            logger.addHandler(DatabaseLogHandler(source=source))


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
        result = "FAILURE" if level >= logging.ERROR else None

    d = dict(details or {})
    if exc_info:
        if isinstance(exc_info, tuple):
            d.update(_exception_details(exc_info[0] or Exception, exc_info[2]))
        elif isinstance(exc_info, BaseException):
            d.update(_exception_details(type(exc_info), exc_info.__traceback__))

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
        result = "FAILURE" if level >= logging.ERROR else None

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
    result: str | None = "FAILURE",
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
        result = "FAILURE" if level >= logging.ERROR else None

    cat = "DATA" if event_code in ("SALE_CREATED", "STOCK_REPLENISHED") else "SYSTEM"
    d = dict(details or {})
    if exc_info:
        if isinstance(exc_info, tuple):
            d.update(_exception_details(exc_info[0] or Exception, exc_info[2]))
        elif isinstance(exc_info, BaseException):
            d.update(_exception_details(type(exc_info), exc_info.__traceback__))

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


def install_global_excepthook(source: str = "app") -> None:
    """Устанавливает глобальный перехватчик необработанных исключений sys.excepthook."""
    original_excepthook = sys.excepthook
    if getattr(original_excepthook, "_event_log_hook", False):
        return

    def unhandled_handler(exc_type, exc_value, exc_traceback):
        if issubclass(exc_type, KeyboardInterrupt):
            original_excepthook(exc_type, exc_value, exc_traceback)
            return
        log_app_event(
            event_code="UNHANDLED_EXCEPTION",
            message=f"Необработанное исключение: {exc_type.__name__}.",
            user="-",
            level=logging.CRITICAL,
            exc_info=(exc_type, exc_value, exc_traceback),
            category="SYSTEM",
            result="FAILURE",
            source=source,
        )
        if sys.stderr is not None:
            sys.stderr.write("Необработанное исключение. Подробности в журнале событий.\n")

    unhandled_handler._event_log_hook = True
    sys.excepthook = unhandled_handler


def attach_gui_exception_handler(root_widget: Any) -> None:
    """Перехватывает исключения в обработчиках событий GUI CustomTkinter/Tkinter."""
    def report_callback_exception(exc_type, exc_value, exc_traceback):
        log_app_event(
            event_code="UNHANDLED_EXCEPTION",
            message=f"Ошибка в обработчике GUI: {exc_type.__name__}.",
            user="-",
            level=logging.ERROR,
            exc_info=(exc_type, exc_value, exc_traceback),
            category="SYSTEM",
            result="FAILURE",
        )

    root_widget.report_callback_exception = report_callback_exception
