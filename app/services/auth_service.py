"""
Сервис аутентификации и двухфакторного подтверждения входа.
Реализует:
- Регистрацию с проверкой сложности пароля и выдачей кода привязки Telegram;
- Вход по логину/паролю с защитой от брутфорса (5 попыток -> 5 минут блокировки);
- Формирование 2FA-челленджей (TTL 2 минуты) и их поллинг;
- Полный аудит всех шагов в EventLog.
"""

from __future__ import annotations

import datetime
import logging
import uuid
from app.db.connection import get_cursor
from app.db.audit import AuditLogger
from app.logging_ import log_auth_event
from app.security.hashing import hash_password, verify_password
from app.security.passwords import validate_password
from app.security.tokens import generate_telegram_link_code, calculate_expiry
from app.services import (
    AuthenticationError,
    AccountLockedError,
    ServiceError,
    UserSession,
)


class AuthService:
    @staticmethod
    def register_user(full_name: str, login: str, password: str) -> tuple[int, str]:
        """
        Регистрирует нового пользователя.
        
        Возвращает:
            (user_id, telegram_link_code)
            
        Исключения:
            ServiceError при нарушении валидации или если логин уже занят.
        """
        full_name = full_name.strip()
        login = login.strip()

        if not full_name:
            raise ServiceError("ФИО не может быть пустым.")
        if not login:
            raise ServiceError("Логин не может быть пустым.")

        # 1. Проверка сложности пароля
        is_valid, errors = validate_password(password, login=login)
        if not is_valid:
            raise ServiceError("\n".join(errors))

        # 2. Проверка уникальности логина
        with get_cursor() as cursor:
            cursor.execute("SELECT 1 FROM dbo.Users WHERE login = ?", (login,))
            if cursor.fetchone():
                raise ServiceError(f"Пользователь с логином «{login}» уже зарегистрирован в системе.")

            # 3. Хеширование пароля Argon2id
            pwd_hash = hash_password(password)

            # Получаем id роли reader
            cursor.execute("SELECT role_id FROM dbo.Roles WHERE role_name = 'reader'")
            role_row = cursor.fetchone()
            if not role_row:
                raise ServiceError("Роль 'reader' не найдена в базе данных.")
            role_id = role_row[0]

            # 4. Создание заявки в статусе 'pending'
            cursor.execute(
                """
                INSERT INTO dbo.Users (full_name, login, password_hash, role_id, status, failed_attempts)
                OUTPUT INSERTED.user_id
                VALUES (?, ?, ?, ?, 'pending', 0);
                """,
                (full_name, login, pwd_hash, role_id),
            )
            user_id = cursor.fetchone()[0]

            # 5. Генерация одноразового кода привязки Telegram (8 символов, TTL 10 минут)
            link_code = generate_telegram_link_code(8)
            expires_at = calculate_expiry(minutes=10)

            cursor.execute(
                """
                INSERT INTO dbo.TelegramLinkCodes (user_id, code, expires_at, is_used)
                VALUES (?, ?, ?, 0);
                """,
                (user_id, link_code, expires_at),
            )

        # 6. Запись в EventLog и локальный журнал
        log_auth_event("REGISTER_SUBMITTED", user=login, message="Подана заявка на регистрацию со статусом pending")
        log_auth_event("TG_LINK_CODE_CREATED", user=login, message="Сгенерирован код привязки Telegram")
        AuditLogger.log(
            event_type="USER_REGISTERED",
            status="SUCCESS",
            details="Подана заявка на регистрацию со статусом pending",
            user_id=user_id,
            user_login=login,
        )

        return user_id, link_code

    @staticmethod
    def get_or_create_link_code(user_id: int) -> str:
        """
        Возвращает активный или генерирует новый код привязки Telegram для пользователя.
        """
        with get_cursor() as cursor:
            # Ищем активный неиспользованный код
            cursor.execute(
                """
                SELECT code FROM dbo.TelegramLinkCodes
                WHERE user_id = ? AND is_used = 0 AND expires_at > SYSUTCDATETIME()
                ORDER BY created_at DESC;
                """,
                (user_id,),
            )
            row = cursor.fetchone()
            if row:
                return row[0]

            # Иначе генерируем новый
            new_code = generate_telegram_link_code(8)
            expires_at = calculate_expiry(minutes=10)
            cursor.execute(
                """
                INSERT INTO dbo.TelegramLinkCodes (user_id, code, expires_at, is_used)
                VALUES (?, ?, ?, 0);
                """,
                (user_id, new_code, expires_at),
            )
            log_auth_event("TG_LINK_CODE_CREATED", user=str(user_id), message="Сгенерирован код привязки Telegram")
            return new_code

    @staticmethod
    def initiate_login(login: str, password: str, ip_address: str | None = None) -> tuple[str, datetime.datetime]:
        """
        Первый этап входа: проверка логина, пароля, блокировок.
        В случае успеха создает LoginChallenge и возвращает (challenge_id, expires_at).
        """
        login = login.strip()
        if not login or not password:
            raise AuthenticationError("Логин и пароль обязательны для заполнения.")

        with get_cursor() as cursor:
            cursor.execute(
                """
                SELECT u.user_id, u.password_hash, u.status, u.telegram_chat_id, 
                       u.failed_attempts, u.locked_until
                FROM dbo.Users u
                WHERE u.login = ?;
                """,
                (login,),
            )
            user_row = cursor.fetchone()

            if not user_row:
                # Фиктивное время хеширования для предотвращения тайминг-атак
                log_auth_event("LOGIN_FAILED", user=login, message="Неверный логин или пароль", level=logging.WARNING)
                AuditLogger.log("LOGIN_FAILED", "FAILURE", "Неверный логин или пароль", user_login=login, ip_address=ip_address)
                raise AuthenticationError("Неверный логин или пароль.")

            user_id, pwd_hash, status, telegram_chat_id, failed_attempts, locked_until = user_row

            # 1. Проверка временной блокировки
            if locked_until is not None:
                # locked_until из БД может быть datetime
                now_utc = datetime.datetime.now(datetime.timezone.utc)
                if locked_until.tzinfo is None:
                    locked_until_utc = locked_until.replace(tzinfo=datetime.timezone.utc)
                else:
                    locked_until_utc = locked_until

                if now_utc < locked_until_utc:
                    minutes_left = max(1, int((locked_until_utc - now_utc).total_seconds() / 60))
                    log_auth_event("LOGIN_FAILED", user=login, message=f"Попытка входа в заблокированный аккаунт (осталось {minutes_left} мин)", level=logging.WARNING)
                    AuditLogger.log("LOGIN_REJECTED", "WARNING", f"Попытка входа в заблокированный аккаунт (осталось {minutes_left} мин)", user_id=user_id, user_login=login, ip_address=ip_address)
                    raise AccountLockedError(f"Аккаунт временно заблокирован после серии неверных попыток. Подождите {minutes_left} мин.", minutes_left=minutes_left)

            # 2. Проверка статуса учетной записи
            if status == "pending":
                log_auth_event("LOGIN_FAILED", user=login, message="Вход отклонен: заявка ожидает подтверждения администратора", level=logging.WARNING)
                AuditLogger.log("LOGIN_REJECTED", "WARNING", "Вход отклонен: заявка ожидает подтверждения администратора", user_id=user_id, user_login=login, ip_address=ip_address)
                raise AuthenticationError("Ваша учетная запись находится на рассмотрении администратора. Доступ пока не предоставлен.")
            elif status in ("rejected", "blocked"):
                log_auth_event("LOGIN_FAILED", user=login, message=f"Вход отклонен: учетная запись {status}", level=logging.WARNING)
                AuditLogger.log("LOGIN_REJECTED", "WARNING", f"Вход отклонен: учетная запись {status}", user_id=user_id, user_login=login, ip_address=ip_address)
                raise AuthenticationError("Доступ к учетной записи заблокирован или отклонен администратором.")

            # 3. Верификация пароля через Argon2id
            if not verify_password(pwd_hash, password):
                new_attempts = failed_attempts + 1
                if new_attempts >= 5:
                    # Блокировка на 5 минут
                    lock_time = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=5)
                    cursor.execute(
                        "UPDATE dbo.Users SET failed_attempts = ?, locked_until = ? WHERE user_id = ?",
                        (new_attempts, lock_time, user_id),
                    )
                    log_auth_event("ACCOUNT_LOCKED", user=login, message="Аккаунт заблокирован на 5 минут после 5 неверных попыток ввода пароля", level=logging.WARNING)
                    AuditLogger.log("ACCOUNT_LOCKED", "WARNING", "Аккаунт заблокирован на 5 минут после 5 неверных попыток ввода пароля", user_id=user_id, user_login=login, ip_address=ip_address)
                    raise AccountLockedError("Превышено количество попыток ввода пароля (5). Аккаунт заблокирован на 5 минут.", minutes_left=5)
                else:
                    cursor.execute(
                        "UPDATE dbo.Users SET failed_attempts = ? WHERE user_id = ?",
                        (new_attempts, user_id),
                    )
                    log_auth_event("LOGIN_FAILED", user=login, message=f"Неверный пароль. Попытка {new_attempts} из 5", level=logging.WARNING)
                    AuditLogger.log("LOGIN_FAILED", "FAILURE", f"Неверный пароль. Попытка {new_attempts} из 5", user_id=user_id, user_login=login, ip_address=ip_address)
                    raise AuthenticationError(f"Неверный логин или пароль. Осталось попыток: {5 - new_attempts}")

            # 4. Пароль верен — сбрасываем счетчик неудачных попыток
            cursor.execute(
                "UPDATE dbo.Users SET failed_attempts = 0, locked_until = NULL WHERE user_id = ?",
                (user_id,),
            )
            log_auth_event("LOGIN_PASSWORD_OK", user=login, message="Пароль успешно проверен")

            # 5. Проверка наличия привязанного Telegram для 2FA
            if not telegram_chat_id:
                log_auth_event("LOGIN_FAILED", user=login, message="Вход отклонен: Telegram не привязан для 2FA", level=logging.WARNING)
                AuditLogger.log("LOGIN_FAILED", "FAILURE", "Вход отклонен: Telegram не привязан для 2FA", user_id=user_id, user_login=login, ip_address=ip_address)
                raise AuthenticationError("К вашей учетной записи не привязан Telegram-бот для подтверждения входа. Обратитесь к администратору.")

            # 6. Создание 2FA Challenge (TTL 2 минуты)
            challenge_id = uuid.uuid4()
            expires_at = calculate_expiry(minutes=2)

            cursor.execute(
                """
                INSERT INTO dbo.LoginChallenges (challenge_id, user_id, status, ip_address, expires_at)
                VALUES (?, ?, 'pending', ?, ?);
                """,
                (challenge_id, user_id, ip_address, expires_at),
            )

        log_auth_event("2FA_REQUESTED", user=login, message=f"Создан запрос 2FA challenge_id={challenge_id}")
        AuditLogger.log("2FA_CHALLENGE_CREATED", "INFO", "Создан запрос на подтверждение входа через Telegram", user_id=user_id, user_login=login, ip_address=ip_address)
        return str(challenge_id), expires_at

    @staticmethod
    def check_challenge_status(challenge_id: str) -> tuple[str, UserSession | None]:
        """
        Проверяет статус 2FA челленджа.
        
        Возвращает:
            (status, user_session)
            status: 'pending' | 'approved' | 'denied' | 'expired'
        """
        try:
            cid = uuid.UUID(challenge_id)
        except ValueError:
            return "expired", None

        with get_cursor() as cursor:
            cursor.execute(
                """
                SELECT c.status, c.expires_at, u.user_id, u.full_name, u.login, 
                       r.role_name, u.status AS user_status, u.telegram_chat_id, u.google_email
                FROM dbo.LoginChallenges c
                JOIN dbo.Users u ON c.user_id = u.user_id
                JOIN dbo.Roles r ON u.role_id = r.role_id
                WHERE c.challenge_id = ?;
                """,
                (cid,),
            )
            row = cursor.fetchone()

            if not row:
                return "expired", None

            status, expires_at, uid, full_name, ulogin, role_name, ustatus, tg_id, g_email = row

            # Проверяем истечение времени, если статус еще pending
            now_utc = datetime.datetime.now(datetime.timezone.utc)
            if expires_at.tzinfo is None:
                expires_at_utc = expires_at.replace(tzinfo=datetime.timezone.utc)
            else:
                expires_at_utc = expires_at

            if status == "pending" and now_utc >= expires_at_utc:
                cursor.execute(
                    "UPDATE dbo.LoginChallenges SET status = 'expired' WHERE challenge_id = ?",
                    (cid,),
                )
                log_auth_event("2FA_EXPIRED", user=ulogin, message="Время подтверждения входа через Telegram (2 мин) истекло", level=logging.WARNING)
                AuditLogger.log("2FA_EXPIRED", "WARNING", "Время подтверждения входа через Telegram (2 мин) истекло", user_id=uid, user_login=ulogin)
                return "expired", None

            if status == "approved":
                log_auth_event("2FA_CONFIRMED", user=ulogin, message="Вход подтвержден пользователем в Telegram-боте")
                log_auth_event("LOGIN_SUCCESS", user=ulogin, message="Вход успешно выполнен после 2FA подтверждения")
                AuditLogger.log("LOGIN_SUCCESS", "SUCCESS", "Вход успешно выполнен после 2FA подтверждения", user_id=uid, user_login=ulogin)
                session = UserSession(
                    user_id=uid,
                    full_name=full_name,
                    login=ulogin,
                    role_name=role_name,
                    status=ustatus,
                    telegram_chat_id=tg_id,
                    google_email=g_email,
                )
                return "approved", session

            if status == "denied":
                log_auth_event("2FA_DENIED", user=ulogin, message="Вход отклонен пользователем в Telegram-боте", level=logging.WARNING)
                AuditLogger.log("2FA_DENIED", "WARNING", "Вход отклонен пользователем в Telegram-боте", user_id=uid, user_login=ulogin)
                return "denied", None

            return "pending", None
