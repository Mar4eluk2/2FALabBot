"""
Тесты токенов, кодов подтверждения и контроля TTL:
- Длина и алфавит кодов привязки Telegram (8 символов, без неоднозначных);
- Числовые одноразовые коды (восстановление);
- Генерация UUID v4 челленджей;
- Хеширование кодов SHA-256;
- Проверка истечения TTL (is_expired).
"""

from __future__ import annotations

import datetime
import uuid
import pytest
from app.security.tokens import (
    generate_telegram_link_code,
    generate_numeric_code,
    generate_challenge_id,
    hash_code,
    calculate_expiry,
    is_expired,
    LINK_ALPHABET,
)


def test_telegram_link_code_properties():
    code = generate_telegram_link_code(8)
    assert len(code) == 8
    assert all(c in LINK_ALPHABET for c in code)
    # Отсутствие символов, которые легко перепутать при чтении
    assert "0" not in code and "O" not in code
    assert "1" not in code and "I" not in code and "l" not in code


def test_numeric_code_properties():
    code = generate_numeric_code(6)
    assert len(code) == 6
    assert code.isdigit()


def test_challenge_id_is_valid_uuid():
    cid = generate_challenge_id()
    assert isinstance(cid, uuid.UUID)
    assert cid.version == 4


def test_hash_code_deterministic():
    code = "ABC99XYZ"
    h1 = hash_code(code)
    h2 = hash_code(code)
    assert h1 == h2
    assert len(h1) == 64


def test_calculate_expiry_and_is_expired():
    future_time = calculate_expiry(minutes=2)
    assert not is_expired(future_time)

    past_time = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=5)
    assert is_expired(past_time)


def test_naive_datetime_handling():
    past_naive_utc = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) - datetime.timedelta(minutes=10)
    assert is_expired(past_naive_utc)
