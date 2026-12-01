"""
Сервис восстановления пароля и логина.
Реализует:
- Безопасный запрос сброса пароля (отправка одноразового кода в Telegram);
- Защиту от перечисления учетных записей (одинаковый ответ для существующих и несуществующих логинов);
- Генерацию одноразового токена для восстановления логина через команду /recover_login в Telegram;
- Проверку сложности нового пароля и запись в EventLog.
"""

from __future__ import annotations

import datetime
import logging
from app.db.connection import get_cursor
from app.db.audit import AuditLogger
from app.logging_ import log_auth_event
from app.security.hashing import hash_password
from app.security.passwords import validate_password
from app.security.tokens import (
    generate_numeric_code,
    generate_telegram_link_code,
    hash_code,
    calculate_expiry,
)
from app.services import ServiceError


class RecoveryService:
    @staticmethod
    def request_password_recovery(login: str) -> str:
        """
        Инициирует процесс сброса пароля.
        
        Защита от перечисления пользователей: всегда возвращает одинаковый текст,
        независимо от того, существует ли пользователь в БД.
        """
        login = login.strip()
        if not login:
            raise ServiceError("Логин обязателен для восстановления пароля.")

        with get_cursor() as cursor:
            cursor.execute(
                """
                SELECT user_id, telegram_chat_id, status
                FROM dbo.Users
                WHERE login = ?;
                """,
                (login,),
            )
            row = cursor.fetchone()

            if row:
                uid, tg_chat_id, status = row
                # Отправляем код только если аккаунт одобрен и Telegram привязан
                if status == "approved" and tg_chat_id:
                    code = generate_numeric_code(6)
                    c_hash = hash_code(code)
                    expires_at = calculate_expiry(minutes=5)

                    # Сохраняем хеш и временный code_plain для отправки ботом в Telegram
                    cursor.execute(
                        """
                        INSERT INTO dbo.RecoveryCodes (user_id, code_hash, code_plain, code_type, expires_at, is_sent, is_used)
                        VALUES (?, ?, ?, 'password', ?, 0, 0);
                        """,
                        (uid, c_hash, code, expires_at),
                    )

                    log_auth_event("PASSWORD_RECOVERY_REQUESTED", user=login, message="Запрошен сброс пароля")
                    AuditLogger.log(
                        "PASSWORD_RECOVERY_REQUESTED",
                        "INFO",
                        "Запрошен код для сброса пароля",
                        user_id=uid,
                        user_login=login,
                    )
            else:
                log_auth_event("PASSWORD_RECOVERY_REQUESTED", user=login, message="Запрос сброса пароля (пользователь не найден)", level=logging.WARNING)
                AuditLogger.log(
                    "PASSWORD_RECOVERY_REQUESTED_UNKNOWN_USER",
                    "INFO",
                    f"Запрос сброса пароля для несуществующего логина: {login}",
                )

        # Единый нейтральный ответ против перечисления пользователей (CWE-204)
        return (
            "Если указанный логин существует в системе и к нему привязан Telegram, "
            "одноразовый код подтверждения был отправлен в чат бота."
        )

    @staticmethod
    def confirm_password_recovery(login: str, code: str, new_password: str) -> None:
        """
        Проверяет одноразовый код и устанавливает новый пароль.
        """
        login = login.strip()
        code = code.strip()

        if not login or not code:
            raise ServiceError("Логин и код подтверждения обязательны.")

        # 1. Валидация сложности нового пароля
        is_valid, errors = validate_password(new_password, login=login)
        if not is_valid:
            raise ServiceError("\n".join(errors))

        c_hash = hash_code(code)

        with get_cursor() as cursor:
            cursor.execute(
                "SELECT user_id, status FROM dbo.Users WHERE login = ?",
                (login,),
            )
            user_row = cursor.fetchone()
            if not user_row:
                AuditLogger.log("PASSWORD_RESET_FAILED", "FAILURE", "Попытка сброса пароля: пользователь не найден", user_login=login)
                raise ServiceError("Неверный или просроченный код подтверждения.")

            uid, status = user_row
            if status != "approved":
                raise ServiceError("Учетная запись не активна.")

            # 2. Поиск активного кода в RecoveryCodes
            cursor.execute(
                """
                SELECT recovery_id, expires_at, is_used
                FROM dbo.RecoveryCodes
                WHERE user_id = ? AND code_hash = ? AND code_type = 'password' AND is_used = 0
                  AND expires_at > SYSUTCDATETIME()
                ORDER BY created_at DESC;
                """,
                (uid, c_hash),
            )
            code_row = cursor.fetchone()

            if not code_row:
                AuditLogger.log("PASSWORD_RESET_FAILED", "FAILURE", "Неверный или просроченный код сброса пароля", user_id=uid, user_login=login)
                raise ServiceError("Неверный или просроченный код подтверждения.")

            recovery_id = code_row[0]

            # 3. Обновляем пароль и аннулируем код
            new_pwd_hash = hash_password(new_password)
            cursor.execute(
                """
                UPDATE dbo.Users
                SET password_hash = ?, failed_attempts = 0, locked_until = NULL, updated_at = SYSUTCDATETIME()
                WHERE user_id = ?;
                """,
                (new_pwd_hash, uid),
            )

            cursor.execute(
                "UPDATE dbo.RecoveryCodes SET is_used = 1, code_plain = NULL WHERE recovery_id = ?",
                (recovery_id,),
            )

        log_auth_event("PASSWORD_CHANGED", user=login, message="Пароль успешно сброшен и обновлен")
        AuditLogger.log(
            "PASSWORD_RESET_SUCCESS",
            "SUCCESS",
            "Пароль успешно сброшен и обновлен",
            user_id=uid,
            user_login=login,
        )

    @staticmethod
    def generate_login_recovery_token() -> tuple[str, datetime.datetime]:
        """
        Генерирует одноразовый код (TTL 5 минут) для восстановления логина.
        Показывается пользователю на экране приложения.
        Пользователь отправляет боту: /recover_login <КОД>.
        """
        code = generate_telegram_link_code(8)
        c_hash = hash_code(code)
        expires_at = calculate_expiry(minutes=5)

        with get_cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO dbo.RecoveryCodes (user_id, code_hash, code_plain, code_type, expires_at, is_used)
                VALUES (NULL, ?, NULL, 'login', ?, 0);
                """,
                (c_hash, expires_at),
            )

        log_auth_event("LOGIN_RECOVERY_REQUESTED", user="-", message="Сгенерирован токен для восстановления логина через Telegram")
        AuditLogger.log(
            "LOGIN_RECOVERY_TOKEN_GENERATED",
            "INFO",
            "Сгенерирован токен для восстановления логина через Telegram-бот",
        )
        return code, expires_at
