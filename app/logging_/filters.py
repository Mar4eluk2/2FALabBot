"""
Фильтр маскирования конфиденциальных данных и секретов в логах:
- Telegram Bot Token
- Google Client Secret
- Хеши паролей (Argon2id)
- Пароли в строках запросов и параметрах
- Одноразовые коды подтверждения и привязки
- Симметричные криптографические ключи
"""

from __future__ import annotations

import logging
import re

# Список регулярных выражений для поиска и маскирования секретов
SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Telegram Bot Token
    (re.compile(r"(?<!\d)\d{5,}:[A-Za-z0-9_-]{30,}"), "[BOT_TOKEN_MASKED]"),
    # Argon2id хеши ($argon2id$v=19$m=65536,t=3,p=4$...)
    (re.compile(r"\$argon2id\$[^\s|]+"), "[HASH_MASKED]"),
    # Google OAuth client secret (GOCSPX-...)
    (re.compile(r"\bGOCSPX-[A-Za-z0-9_-]+\b"), "[GOOGLE_SECRET_MASKED]"),
    # 256-битные hex-ключи (64 шестнадцатеричных символа)
    (re.compile(r"\b[0-9a-fA-F]{64}\b"), "[HEX_KEY_MASKED]"),
    (re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+"), r"\1 ******"),
    (re.compile(r"(?i)(://)[^/\s@]+@"), r"\1******@"),
    (re.compile(
        r"""(?ix)(?<![\w-])(
            password|passwd|pwd|пароль|(?:(?:access|refresh|id|bot)[_-]?)?token|токен|
            (?:(?:otp|link|recovery|verification)[_-]?)?code|код|otp|
            client[_-]?secret|secret|api[_-]?key|challenge[_-]?id|code[_-]?verifier
        )["']?\s*[:=]\s*(?:\{(?:[^}]|}})*\}|"[^"\\]*(?:\\.[^"\\]*)*"|'[^'\\]*(?:\\.[^'\\]*)*'|[^\s|;,&]+)"""
    ), r"\1=******"),
]


def mask_string(text: str) -> str:
    """Применяет правила маскирования ко входящему тексту."""
    if not isinstance(text, str):
        return text
    masked = text
    for pattern, replacement in SECRET_PATTERNS:
        masked = pattern.sub(replacement, masked)
    return masked


class SecretMaskingFilter(logging.Filter):
    """
    Фильтр logging, автоматически маскирующий конфиденциальные данные в LogRecord.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        # Если есть аргументы форматирования, объединяем их в единое сообщение перед маскированием
        if record.args:
            try:
                record.msg = record.getMessage()
                record.args = ()
            except Exception:
                pass

        # 1. Маскируем основное сообщение
        if isinstance(record.msg, str):
            record.msg = mask_string(record.msg)

        # 2. Маскируем атрибуты extra (user, event_code), если в них попал секрет
        if hasattr(record, "user") and isinstance(record.user, str):
            record.user = mask_string(record.user)
        if hasattr(record, "event_code") and isinstance(record.event_code, str):
            record.event_code = mask_string(record.event_code)

        return True
