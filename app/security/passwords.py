"""
Модуль валидации политики сложности паролей.
Требования:
1. Длина >= 12 символов
2. Заглавные буквы (A-Z, А-Я)
3. Строчные буквы (a-z, а-я)
4. Цифры (0-9)
5. Специальные символы (!@#$%^&*()_+-=[]{}|;:,.<>?/~`"'\\)
6. Пароль не должен содержать логин (регистронезависимо)
7. Пароль не должен входить в список наиболее распространенных/утекших паролей
"""

from __future__ import annotations

import re

# Список распространенных и легко угадываемых паролей (фрагменты и частые базы)
COMMON_PASSWORDS: frozenset[str] = frozenset({
    "123456789012",
    "password12345",
    "password123456",
    "admin12345678",
    "qwertyuiop12",
    "qwertyuiopas",
    "pharmacy12345",
    "pharmacy2026!",
    "administrator1",
    "welcome123456",
    "iloveyou12345",
    "monkey1234567",
    "dragon1234567",
    "master1234567",
    "sunshine12345",
    "princess12345",
    "football12345",
    "superman12345",
    "trustnoone123",
    "letmein123456",
    "default123456",
    "changeme12345",
    "secret1234567",
    "pass123456789",
    "qwerty1234567",
    "йцукенгшщзхъ1",
    "пароль1234567",
    "аптека1234567",
})

SPECIAL_CHARS_PATTERN = re.compile(r"""[!@#$%^&*()_+\-=\[\]{}|;:,.<>?/~`"'\\]""")
UPPER_PATTERN = re.compile(r"[A-ZА-ЯЁ]")
LOWER_PATTERN = re.compile(r"[a-zа-яё]")
DIGIT_PATTERN = re.compile(r"\d")


def validate_password(password: str, login: str | None = None) -> tuple[bool, list[str]]:
    """
    Проверяет пароль на соответствие требованиям политики безопасности.
    
    Возвращает:
        (is_valid, errors_list)
    """
    errors: list[str] = []

    if not password:
        return False, ["Пароль не может быть пустым."]

    # 1. Длина >= 12
    if len(password) < 12:
        errors.append("Длина пароля должна быть не менее 12 символов.")

    # 2. Заглавные буквы
    if not UPPER_PATTERN.search(password):
        errors.append("Пароль должен содержать хотя бы одну заглавную букву (A-Z или А-Я).")

    # 3. Строчные буквы
    if not LOWER_PATTERN.search(password):
        errors.append("Пароль должен содержать хотя бы одну строчную букву (a-z или а-я).")

    # 4. Цифры
    if not DIGIT_PATTERN.search(password):
        errors.append("Пароль должен содержать хотя бы одну цифру (0-9).")

    # 5. Специальный символ
    if not SPECIAL_CHARS_PATTERN.search(password):
        errors.append("Пароль должен содержать хотя бы один специальный символ (!@#$%^&*...).")

    # 6. Отсутствие логина в пароле
    if login and len(login.strip()) >= 3:
        clean_login = login.strip().lower()
        if clean_login in password.lower():
            errors.append("Пароль не должен содержать ваш логин.")

    # 7. Проверка по словарю распространенных паролей
    normalized_pwd = password.strip().lower()
    if normalized_pwd in COMMON_PASSWORDS:
        errors.append("Данный пароль слишком распространен и небезопасен. Выберите другой.")

    return len(errors) == 0, errors
