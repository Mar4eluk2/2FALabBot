"""
Автоматизированные тесты подсистемы протоколирования (лабораторная работа № 3):
1. Проверка структуры и формата строки лога (YYYY-MM-DD HH:MM:SS | LEVEL | LOGGER | EVENT_CODE | user=<...> | msg);
2. Гарантия отсутствия секретов в логах (маскирование паролей, токенов, кодов, хешей);
3. Защита от подделки записей журнала (удаление переводов строк CRLF из сообщений и полей);
4. Проверка корректности загрузки конфигурации logging.json и применения встроенных настроек по умолчанию при отсутствии файла.
"""

from __future__ import annotations

import json
import logging
import re
import tempfile
from pathlib import Path
import pytest

from app.logging_.filters import SecretMaskingFilter, mask_string
from app.logging_.formatters import StructuredLineFormatter, sanitize_value
from app.logging_ import get_default_config, setup_logging


LOG_LINE_REGEX = re.compile(
    r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \| (DEBUG|INFO|WARNING|ERROR|CRITICAL) \| [^|]+ \| [^|]+ \| user=[^|]+ \| .+$"
)


def test_sanitize_value():
    """Проверяет удаление переносов строк и возвращение безопасной строки."""
    assert sanitize_value(None) == "-"
    assert sanitize_value("") == "-"
    assert sanitize_value("admin\r\nattacker") == "admin attacker"
    assert sanitize_value("line1\nline2\rline3") == "line1 line2 line3"


def test_structured_formatter_format():
    """Проверяет формат строки журнала YYYY-MM-DD HH:MM:SS | LEVEL | LOGGER | EVENT_CODE | user=<...> | msg."""
    formatter = StructuredLineFormatter()
    record = logging.LogRecord(
        name="auth",
        level=logging.INFO,
        pathname=__file__,
        lineno=10,
        msg="Тестовое сообщение аутентификации",
        args=(),
        exc_info=None,
    )
    record.event_code = "LOGIN_SUCCESS"
    record.user = "ivanov"

    formatted = formatter.format(record)
    assert LOG_LINE_REGEX.match(formatted), f"Строка не соответствует формату: {formatted}"
    assert " | INFO | auth | LOGIN_SUCCESS | user=ivanov | Тестовое сообщение аутентификации" in formatted
    assert "\n" not in formatted
    assert "\r" not in formatted


def test_crlf_injection_prevention():
    """Проверяет защиту от Log Injection (CWE-117) при попытке внедрения переносов строк."""
    formatter = StructuredLineFormatter()
    malicious_msg = "Нормальный вход\r\n2026-01-01 00:00:00 | CRITICAL | auth | ADMIN_PWNED | user=root | Фейковая запись"
    record = logging.LogRecord(
        name="auth\nlogger",
        level=logging.WARNING,
        pathname=__file__,
        lineno=20,
        msg=malicious_msg,
        args=(),
        exc_info=None,
    )
    record.event_code = "ATTACK\r\nCODE"
    record.user = "admin\nfake_user"

    formatted = formatter.format(record)
    # В результирующей строке не должно быть ни одного переноса строки!
    assert "\n" not in formatted
    assert "\r" not in formatted
    # Все переносы заменены на пробелы
    assert "Нормальный вход  2026-01-01" in formatted or "Нормальный вход 2026-01-01" in formatted


def test_secret_masking_passwords():
    """Проверяет маскирование открытых паролей в сообщениях."""
    raw = "Пользователь ввел пароль password=SuperSecretPassword123! и pwd: MyAnotherSecret"
    masked = mask_string(raw)
    assert "SuperSecretPassword123!" not in masked
    assert "MyAnotherSecret" not in masked
    assert "password=******" in masked
    assert "pwd=******" in masked


def test_secret_masking_tokens_and_hashes():
    """Проверяет маскирование токенов Telegram, хэшей Argon2, кодов и Google secrets."""
    bot_token = "0000000000:" + "A" * 35
    argon_hash = "$argon2id$v=19$m=65536,t=3,p=4$someSaltString$someHashedDataValue"
    google_secret = "GOCSPX-" + "Z" * 28
    hex_key = "0e8aaa9367feebb8a4854da37624d97d73c3c695ed2a62ce92e30b539a92f81d"
    otp_code = "code=482910"

    raw = f"Секреты: {bot_token}, {argon_hash}, {google_secret}, {hex_key}, {otp_code}"
    masked = mask_string(raw)

    assert bot_token not in masked
    assert argon_hash not in masked
    assert google_secret not in masked
    assert hex_key not in masked
    assert "482910" not in masked

    assert "[BOT_TOKEN_MASKED]" in masked
    assert "[HASH_MASKED]" in masked
    assert "[GOOGLE_SECRET_MASKED]" in masked
    assert "[HEX_KEY_MASKED]" in masked
    assert "code=******" in masked


def test_secret_masking_filter_in_pipeline():
    """Проверяет работу SecretMaskingFilter внутри конвейера LogRecord."""
    sfilter = SecretMaskingFilter()
    bot_token = "0000000000:" + "A" * 35
    record = logging.LogRecord(
        name="auth",
        level=logging.ERROR,
        pathname=__file__,
        lineno=30,
        msg="Сбой проверки: password=%s, token=%s",
        args=("PlainPwd999!", bot_token),
        exc_info=None,
    )
    record.user = "GOCSPX-secret_in_user"

    sfilter.filter(record)
    assert "PlainPwd999!" not in record.msg
    assert "PlainPwd999!" not in str(record.args)
    assert bot_token not in record.msg
    assert "GOCSPX" not in record.user
    assert "password=******" in record.msg
    assert "token=******" in record.msg


def test_default_config_structure():
    """Проверяет структуру встроенной конфигурации по умолчанию."""
    cfg = get_default_config(log_dir="temp_logs", prefix="bot_")
    assert cfg["version"] == 1
    assert "auth_file" in cfg["handlers"]
    assert "access_file" in cfg["handlers"]
    assert "db_file" in cfg["handlers"]
    assert "app_file" in cfg["handlers"]
    assert "error_file" in cfg["handlers"]

    # Проверка параметров ротации
    assert cfg["handlers"]["auth_file"]["when"] == "midnight"
    assert cfg["handlers"]["auth_file"]["backupCount"] == 30
    assert cfg["handlers"]["access_file"]["when"] == "midnight"
    assert cfg["handlers"]["access_file"]["backupCount"] == 30

    assert cfg["handlers"]["db_file"]["maxBytes"] == 5 * 1024 * 1024
    assert cfg["handlers"]["db_file"]["backupCount"] == 5
    assert cfg["handlers"]["app_file"]["maxBytes"] == 5 * 1024 * 1024
    assert cfg["handlers"]["error_file"]["maxBytes"] == 5 * 1024 * 1024


def test_setup_logging_fallback_on_missing_file():
    """Проверяет корректный fallback при отсутствии конфигурационного файла."""
    tmpdir = tempfile.mkdtemp()
    try:
        fake_config = Path(tmpdir) / "non_existent.json"
        log_dir = Path(tmpdir) / "logs"

        # Не должно вызывать исключений
        setup_logging(config_path=str(fake_config), log_dir=str(log_dir))

        test_logger = logging.getLogger("auth")
        test_logger.info("Проверка fallback логгера", extra={"event_code": "TEST_FALLBACK", "user": "tester"})

        auth_log = log_dir / "auth.log"
        assert auth_log.exists()
        content = auth_log.read_text(encoding="utf-8")
        assert "TEST_FALLBACK" in content
        assert "user=tester" in content
    finally:
        # Закрываем файловые дескрипторы для освобождения на Windows
        logging.shutdown()
        import shutil
        shutil.rmtree(tmpdir, ignore_errors=True)
        # Восстанавливаем рабочую конфигурацию логов
        setup_logging()
