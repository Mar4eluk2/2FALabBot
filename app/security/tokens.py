"""
Модуль генерации и валидации криптографически стойких токенов и одноразовых кодов.
Использует secrets (CSPRNG) и строгие TTL.
"""

from __future__ import annotations

import datetime
import hashlib
import secrets
import string
import uuid

# Алфавит для кодов привязки Telegram (без схожих символов O/0, I/1/l)
LINK_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
DIGITS_ALPHABET = string.digits


def generate_telegram_link_code(length: int = 8) -> str:
    """Генерирует 8-символьный одноразовый код для привязки Telegram."""
    return "".join(secrets.choice(LINK_ALPHABET) for _ in range(length))


def generate_numeric_code(length: int = 6) -> str:
    """Генерирует одноразовый 6-значный цифровой код (восстановление пароля/логина)."""
    return "".join(secrets.choice(DIGITS_ALPHABET) for _ in range(length))


def generate_challenge_id() -> uuid.UUID:
    """Генерирует уникальный идентификатор сессии подтверждения 2FA."""
    return uuid.uuid4()


def hash_code(code: str) -> str:
    """Хеширует одноразовый код алгоритмом SHA-256 для безопасного хранения в БД."""
    return hashlib.sha256(code.strip().encode("utf-8")).hexdigest()


def calculate_expiry(minutes: int = 10) -> datetime.datetime:
    """Возвращает дату/время истечения срока жизни в UTC."""
    return datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=minutes)


def is_expired(expires_at: datetime.datetime) -> bool:
    """Проверяет, истек ли срок действия метки времени."""
    now = datetime.datetime.now(datetime.timezone.utc)
    # Если expires_at наивный (без timezone), приводим к UTC
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=datetime.timezone.utc)
    return now >= expires_at
