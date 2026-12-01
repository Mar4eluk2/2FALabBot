"""
Пакет сервисов бизнес-логики и сценариев информационной безопасности.
"""

from __future__ import annotations
from dataclasses import dataclass
import datetime


class ServiceError(Exception):
    """Базовое исключение слоя сервисов."""
    pass


class AccessDeniedError(ServiceError):
    """Исключение отказа в доступе (RBAC)."""
    pass


class AuthenticationError(ServiceError):
    """Исключение при ошибках аутентификации."""
    pass


class AccountLockedError(AuthenticationError):
    """Исключение при блокировке аккаунта."""
    def __init__(self, message: str, minutes_left: int):
        super().__init__(message)
        self.minutes_left = minutes_left


@dataclass
class UserSession:
    """Модель активной сессии пользователя."""
    user_id: int
    full_name: str
    login: str
    role_name: str
    status: str
    telegram_chat_id: int | None = None
    google_email: str | None = None
