"""
Сервис Google OAuth 2.0 (InstalledAppFlow).
Реализует:
- Локальный redirect и безопасную проверку Google ID-токена;
- Прямой вход БЕЗ 2FA, если email привязан к одобренному аккаунту;
- Создание заявки в статусе 'pending', если email неизвестен;
- Привязку и отвязку Google-аккаунта в профиле;
- Полное и детальное журналирование событий GOOGLE_LOGIN_SUCCESS, GOOGLE_LOGIN_FAILED, GOOGLE_LINKED, GOOGLE_UNLINKED.
"""

from __future__ import annotations

import logging
from google_auth_oauthlib.flow import InstalledAppFlow
from google.oauth2 import id_token
from google.auth.transport import requests as google_requests

from app.config import config
from app.db.connection import get_cursor
from app.services import ServiceError, UserSession
from app.services.event_log_service import log_event

logger = logging.getLogger(__name__)

SCOPES = [
    "openid",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/userinfo.profile",
]


class GoogleAuthService:
    @staticmethod
    def _create_flow() -> InstalledAppFlow:
        """Создает и настраивает объект InstalledAppFlow."""
        if config.google_client_secret_file:
            return InstalledAppFlow.from_client_secrets_file(
                config.google_client_secret_file,
                scopes=SCOPES,
            )

        if not config.google_client_id or not config.google_client_secret:
            raise ServiceError(
                "Google OAuth 2.0 не настроен в файле .env.\n"
                "Необходимо указать GOOGLE_CLIENT_ID и GOOGLE_CLIENT_SECRET, "
                "либо путь к GOOGLE_CLIENT_SECRET_FILE."
            )

        client_config = {
            "installed": {
                "client_id": config.google_client_id,
                "client_secret": config.google_client_secret,
                "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                "token_uri": "https://oauth2.googleapis.com/token",
                "redirect_uris": ["http://localhost", "http://127.0.0.1"],
            }
        }
        return InstalledAppFlow.from_client_config(client_config, scopes=SCOPES)

    @classmethod
    def _run_oauth_flow(cls) -> tuple[str, str | None]:
        """
        Запускает локальный браузерный поток авторизации.
        Возвращает (email, full_name).
        """
        try:
            flow = cls._create_flow()
            flow.run_local_server(
                port=0,
                prompt="consent",
                success_message="Авторизация через Google успешно завершена! Можете вернуться в приложение.",
            )
            credentials = flow.credentials
        except Exception as e:
            err_str = str(e).lower()
            reason = "consent_cancelled" if "cancel" in err_str or "access_denied" in err_str else "network_error"
            log_event(
                category="AUTH",
                event_code="GOOGLE_LOGIN_FAILED",
                level="WARNING",
                result="FAILURE",
                auth_method="google",
                message=f"Ошибка Google OAuth потока: {reason}",
                details={"reason": reason},
            )
            raise ServiceError(f"Ошибка входа через Google ({reason}): {e}") from e

        # Валидация ID-токена
        try:
            request = google_requests.Request()
            id_info = id_token.verify_oauth2_token(
                credentials.id_token,
                request,
                config.google_client_id,
            )
        except Exception as e:
            log_event(
                category="AUTH",
                event_code="GOOGLE_LOGIN_FAILED",
                level="WARNING",
                result="FAILURE",
                auth_method="google",
                message="Невалидный токен Google ID",
                details={"reason": "token_invalid"},
            )
            raise ServiceError(f"Не удалось валидировать Google ID-токен: {e}") from e

        email = id_info.get("email")
        if not email or not id_info.get("email_verified", False):
            log_event(
                category="AUTH",
                event_code="GOOGLE_LOGIN_FAILED",
                level="WARNING",
                result="FAILURE",
                auth_method="google",
                message="Google email не подтвержден",
                details={"reason": "other"},
            )
            raise ServiceError("Google-аккаунт не предоставил подтвержденный адрес электронной почты.")

        name = id_info.get("name")
        return email.lower(), name

    @classmethod
    def login_with_google(cls) -> tuple[str, UserSession | None, str]:
        """
        Сценарий входа через Google OAuth.
        
        Возвращает:
            (status, user_session, message)
            status: 'approved' | 'pending_created' | 'pending_exists' | 'rejected'
        """
        email, full_name = cls._run_oauth_flow()

        with get_cursor() as cursor:
            # Ищем пользователя с таким google_email
            cursor.execute(
                """
                SELECT u.user_id, u.full_name, u.login, r.role_name, u.status, u.telegram_chat_id, u.google_email
                FROM dbo.Users u
                JOIN dbo.Roles r ON u.role_id = r.role_id
                WHERE u.google_email = ?;
                """,
                (email,),
            )
            row = cursor.fetchone()

            if row:
                uid, u_full_name, ulogin, role_name, ustatus, tg_id, g_email = row

                if ustatus == "approved":
                    log_event(
                        category="AUTH",
                        event_code="GOOGLE_LOGIN_SUCCESS",
                        level="INFO",
                        result="SUCCESS",
                        user_id=uid,
                        actor_login=ulogin,
                        auth_method="google",
                        message="Успешный вход через Google OAuth.",
                        details={"role": role_name},
                    )
                    session = UserSession(
                        user_id=uid,
                        full_name=u_full_name,
                        login=ulogin,
                        role_name=role_name,
                        status=ustatus,
                        telegram_chat_id=tg_id,
                        google_email=g_email,
                    )
                    return "approved", session, "Успешный вход!"

                elif ustatus == "pending":
                    log_event(
                        category="AUTH",
                        event_code="GOOGLE_LOGIN_FAILED",
                        level="WARNING",
                        result="FAILURE",
                        user_id=uid,
                        actor_login=ulogin,
                        auth_method="google",
                        message="Вход через Google отклонён. Заявка ожидает подтверждения.",
                        details={"reason": "account_pending"},
                    )
                    return "pending_exists", None, "Ваша заявка ожидает одобрения администратором системы."

                else:
                    log_event(
                        category="AUTH",
                        event_code="GOOGLE_LOGIN_FAILED",
                        level="WARNING",
                        result="FAILURE",
                        user_id=uid,
                        actor_login=ulogin,
                        auth_method="google",
                        message="Вход через Google отклонён. Учётная запись неактивна.",
                        details={"reason": "account_inactive", "status": ustatus},
                    )
                    return "rejected", None, "Учетная запись заблокирована или отклонена администратором."

            # Если email не привязан к существующему аккаунту
            log_event(
                category="AUTH",
                event_code="GOOGLE_LOGIN_FAILED",
                level="WARNING",
                result="FAILURE",
                auth_method="google",
                message="Google-аккаунт не привязан к учётной записи.",
                details={"reason": "email_not_linked"},
            )

            # Создаем новую заявку со статусом 'pending'
            cursor.execute("SELECT role_id FROM dbo.Roles WHERE role_name = 'reader'")
            role_id = cursor.fetchone()[0]

            display_name = full_name or email.split("@")[0]
            base_login = email.split("@")[0]
            candidate_login = base_login
            idx = 1
            while True:
                cursor.execute("SELECT 1 FROM dbo.Users WHERE login = ?", (candidate_login,))
                if not cursor.fetchone():
                    break
                candidate_login = f"{base_login}_{idx}"
                idx += 1

            dummy_pwd_hash = "OAUTH_GOOGLE_EXTERNAL_AUTH"

            cursor.execute(
                """
                INSERT INTO dbo.Users (full_name, login, password_hash, role_id, status, google_email)
                OUTPUT INSERTED.user_id
                VALUES (?, ?, ?, ?, 'pending', ?);
                """,
                (display_name, candidate_login, dummy_pwd_hash, role_id, email),
            )
            new_uid = cursor.fetchone()[0]

        log_event(
            category="AUTH",
            event_code="REGISTER_SUBMITTED",
            level="INFO",
            result="SUCCESS",
            user_id=new_uid,
            actor_login=candidate_login,
            auth_method="google",
            message="Создана заявка на регистрацию через Google OAuth.",
            details={"role": "reader"},
        )

        return (
            "pending_created",
            None,
            f"Создана новая заявка для {email} (логин: {candidate_login}). "
            "Доступ будет открыт после подтверждения администратором.",
        )

    @classmethod
    def link_google_to_current_user(cls, user_id: int) -> str:
        """
        Привязывает Google-аккаунт к текущему аутентифицированному пользователю.
        """
        email, _ = cls._run_oauth_flow()

        with get_cursor() as cursor:
            cursor.execute(
                "SELECT user_id, login FROM dbo.Users WHERE google_email = ? AND user_id != ?",
                (email, user_id),
            )
            row = cursor.fetchone()
            if row:
                raise ServiceError(f"Google email «{email}» уже привязан к другому пользователю ({row[1]}).")

            cursor.execute(
                "UPDATE dbo.Users SET google_email = ? WHERE user_id = ?",
                (email, user_id),
            )
            cursor.execute("SELECT login FROM dbo.Users WHERE user_id = ?", (user_id,))
            account = cursor.fetchone()

        log_event(
            category="AUTH",
            event_code="GOOGLE_LINKED",
            level="INFO",
            result="SUCCESS",
            user_id=user_id,
            actor_login=account[0] if account else None,
            auth_method="google",
            message="Google-аккаунт привязан к профилю.",
        )
        return email

    @staticmethod
    def unlink_google_account(user_id: int) -> None:
        """Отвязывает Google-аккаунт от профиля пользователя."""
        with get_cursor() as cursor:
            cursor.execute("SELECT login FROM dbo.Users WHERE user_id = ?", (user_id,))
            row = cursor.fetchone()
            login = row[0] if row else None

            cursor.execute(
                "UPDATE dbo.Users SET google_email = NULL WHERE user_id = ?",
                (user_id,),
            )

        log_event(
            category="AUTH",
            event_code="GOOGLE_UNLINKED",
            level="WARNING",
            result="SUCCESS",
            user_id=user_id,
            actor_login=login or str(user_id),
            auth_method="google",
            message="Google-аккаунт отвязан от профиля",
            details={"user_id": user_id},
        )
