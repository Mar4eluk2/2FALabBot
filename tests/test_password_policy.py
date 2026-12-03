"""
Тесты валидатора политики сложности паролей:
- Длина >= 12
- Наличие заглавных и строчных букв
- Наличие цифр
- Наличие специальных символов
- Отсутствие логина в пароле (case-insensitive)
- Отсутствие в словаре частых паролей
"""

from __future__ import annotations

import pytest
from app.security.passwords import validate_password


def test_password_too_short():
    ok, errors = validate_password("Short1!a")
    assert not ok
    assert any("не менее 12" in err for err in errors)


def test_password_missing_uppercase():
    ok, errors = validate_password("lowercase12345!@#")
    assert not ok
    assert any("заглавную" in err for err in errors)


def test_password_missing_lowercase():
    ok, errors = validate_password("UPPERCASE12345!@#")
    assert not ok
    assert any("строчную" in err for err in errors)


def test_password_missing_digit():
    ok, errors = validate_password("NoDigitsHere!@#$Abc")
    assert not ok
    assert any("цифру" in err for err in errors)


def test_password_missing_special_char():
    ok, errors = validate_password("NoSpecialChar1234Abc")
    assert not ok
    assert any("специальный" in err for err in errors)


def test_password_containing_login():
    ok, errors = validate_password("Secr3t!Pharmacist999", login="pharmacist")
    assert not ok
    assert any("логин" in err for err in errors)


def test_password_in_common_blacklist():
    ok, errors = validate_password("password123456", login="user1")
    assert not ok
    assert any("распространен" in err for err in errors)


def test_valid_strong_password_latin():
    ok, errors = validate_password("SuperSecret#2026_Rx!", login="alice")
    assert ok
    assert len(errors) == 0


def test_valid_strong_password_cyrillic():
    ok, errors = validate_password("НадежныйПароль!2026_Фарм", login="иванов")
    assert ok
    assert len(errors) == 0


def test_empty_password():
    ok, errors = validate_password("")
    assert not ok
    assert any("не может быть пустым" in err for err in errors)
