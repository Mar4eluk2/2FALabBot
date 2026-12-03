"""
Тесты криптографического хеширования паролей Argon2id:
- Корректный формат PHC ($argon2id$)
- Успешная верификация пароля
- Отклонение неверного пароля
- Уникальность солей (разные хеши для одинакового пароля)
- Безопасная обработка невалидных/поврежденных строк хеша
"""

from __future__ import annotations

import pytest
from app.security.hashing import hash_password, verify_password


def test_argon2id_format():
    password = "CorrectHorseBatteryStaple!2026"
    h = hash_password(password)
    assert h.startswith("$argon2id$")
    assert "m=65536,t=3,p=4" in h


def test_argon2id_verification_success():
    password = "CorrectHorseBatteryStaple!2026"
    h = hash_password(password)
    assert verify_password(h, password) is True


def test_argon2id_verification_failure():
    password = "CorrectHorseBatteryStaple!2026"
    h = hash_password(password)
    assert verify_password(h, "WrongPassword!2026") is False


def test_argon2id_salt_uniqueness():
    password = "SamePasswordEveryTime!999"
    h1 = hash_password(password)
    h2 = hash_password(password)
    assert h1 != h2, "Хеши одного и того же пароля должны различаться благодаря CSPRNG соли!"
    assert verify_password(h1, password) is True
    assert verify_password(h2, password) is True


def test_argon2id_corrupted_hash():
    assert verify_password("not-a-valid-argon2-hash", "password") is False
    assert verify_password("", "password") is False
    assert verify_password("$argon2id$v=19$m=65536$corrupted", "password") is False
