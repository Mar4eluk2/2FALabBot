"""
Модуль криптографического хеширования паролей с использованием Argon2id.
Библиотека: argon2-cffi.
"""

from __future__ import annotations

import logging
from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError

logger = logging.getLogger(__name__)

# Рекомендуемые параметры RFC 9106 для Argon2id:
# time_cost: 3 итерации
# memory_cost: 65536 KiB (64 MiB)
# parallelism: 4 потока
# hash_len: 32 байта (256 бит)
# salt_len: 16 байт (128 бит CSPRNG соли)
_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)


def hash_password(password: str) -> str:
    """
    Хеширует пароль алгоритмом Argon2id со случайной солью.
    Возвращает строковое представление хеша в формате PHC.
    """
    if not isinstance(password, str):
        raise TypeError("Пароль должен быть строкой.")
    return _hasher.hash(password)


def verify_password(hash_value: str, password: str) -> bool:
    """
    Верифицирует пароль против сохраненного хеша Argon2.
    Защищен от атак по времени (константное время сравнения).
    """
    if not hash_value or not password:
        return False
    try:
        return _hasher.verify(hash_value, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False
    except Exception as e:
        logger.warning("Неожиданная ошибка при верификации пароля: %s", type(e).__name__)
        return False


def needs_rehash(hash_value: str) -> bool:
    """
    Проверяет, нужно ли перехешировать пароль с новыми параметрами.
    """
    try:
        return _hasher.check_needs_rehash(hash_value)
    except Exception:
        return True
