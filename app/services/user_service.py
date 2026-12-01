"""
Сервис управления пользователями и ролями (RBAC).
Доступ к административным функциям строго ограничен ролью 'admin'.
Роль 'reader' имеет доступ только к чтению безопасного представления v_user_accounts.
"""

from __future__ import annotations

import logging
from typing import Any
from app.db.connection import get_cursor
from app.db.audit import AuditLogger
from app.logging_ import log_access_event, log_auth_event
from app.services import AccessDeniedError, ServiceError, UserSession


class UserService:
    @staticmethod
    def _assert_admin(caller: UserSession) -> None:
        """Проверяет права администратора в сервисном слое."""
        if caller.role_name != "admin":
            log_access_event(
                "ACCESS_DENIED",
                user=caller.login,
                message=f"Попытка административного действия пользователем с ролью '{caller.role_name}'",
            )
            AuditLogger.log(
                "ACCESS_DENIED",
                "WARNING",
                f"Попытка выполнения административного действия пользователем с ролью '{caller.role_name}'",
                user_id=caller.user_id,
                user_login=caller.login,
            )
            raise AccessDeniedError("Действие запрещено: требуются права администратора.")

    @classmethod
    def list_users(cls, caller: UserSession) -> list[dict[str, Any]]:
        """
        Возвращает список пользователей в зависимости от роли вызывающего:
        - admin: полный список с привязками и статусами блокировок
        - reader: безопасный реестр из представления v_user_accounts
        - pharmacist: отказ в доступе
        """
        if caller.role_name == "admin":
            with get_cursor() as cursor:
                cursor.execute(
                    """
                    SELECT u.user_id, u.full_name, u.login, r.role_name, u.status, 
                           u.telegram_chat_id, u.google_email, u.failed_attempts, 
                           u.locked_until, u.created_at
                    FROM dbo.Users u
                    JOIN dbo.Roles r ON u.role_id = r.role_id
                    ORDER BY u.user_id ASC;
                    """
                )
                columns = [col[0] for col in cursor.description]
                return [dict(zip(columns, row)) for row in cursor.fetchall()]

        elif caller.role_name == "reader":
            with get_cursor() as cursor:
                # Чтение строго через защищенное представление v_user_accounts
                cursor.execute(
                    """
                    SELECT user_id, full_name, login, role_name, status, created_at
                    FROM dbo.v_user_accounts
                    ORDER BY user_id ASC;
                    """
                )
                columns = [col[0] for col in cursor.description]
                return [dict(zip(columns, row)) for row in cursor.fetchall()]

        else:
            log_access_event("ACCESS_DENIED", user=caller.login, message=f"Пользователь с ролью '{caller.role_name}' не имеет доступа к просмотру учетных записей")
            raise AccessDeniedError("Пользователь с ролью 'pharmacist' не имеет доступа к просмотру учетных записей.")

    @classmethod
    def approve_user(cls, caller: UserSession, target_user_id: int, target_role_name: str = "reader") -> None:
        """Одобрение заявки на регистрацию с назначением роли."""
        cls._assert_admin(caller)

        with get_cursor() as cursor:
            cursor.execute("SELECT role_id FROM dbo.Roles WHERE role_name = ?", (target_role_name,))
            role_row = cursor.fetchone()
            if not role_row:
                raise ServiceError(f"Роль «{target_role_name}» не существует.")
            role_id = role_row[0]

            # Вызов хранимой процедуры sp_ApproveUser
            cursor.execute(
                "EXEC dbo.sp_ApproveUser @admin_user_id=?, @target_user_id=?, @new_status='approved', @new_role_id=?",
                (caller.user_id, target_user_id, role_id),
            )
        log_auth_event("REGISTER_APPROVED", user=caller.login, message=f"Одобрена заявка пользователя ID={target_user_id} с ролью {target_role_name}")

    @classmethod
    def reject_user(cls, caller: UserSession, target_user_id: int) -> None:
        """Отклонение заявки на регистрацию."""
        cls._assert_admin(caller)

        with get_cursor() as cursor:
            cursor.execute(
                "EXEC dbo.sp_ApproveUser @admin_user_id=?, @target_user_id=?, @new_status='rejected', @new_role_id=NULL",
                (caller.user_id, target_user_id),
            )
        log_auth_event("REGISTER_REJECTED", user=caller.login, message=f"Отклонена заявка пользователя ID={target_user_id}")

    @classmethod
    def change_user_role(cls, caller: UserSession, target_user_id: int, new_role_name: str) -> None:
        """Изменение роли пользователя."""
        cls._assert_admin(caller)

        if caller.user_id == target_user_id and new_role_name != "admin":
            raise ServiceError("Администратор не может понизить собственную роль.")

        with get_cursor() as cursor:
            cursor.execute("SELECT role_id FROM dbo.Roles WHERE role_name = ?", (new_role_name,))
            role_row = cursor.fetchone()
            if not role_row:
                raise ServiceError(f"Роль «{new_role_name}» не найдена.")
            role_id = role_row[0]

            cursor.execute(
                "SELECT u.login, r.role_name, u.status FROM dbo.Users u JOIN dbo.Roles r ON u.role_id = r.role_id WHERE u.user_id = ?",
                (target_user_id,),
            )
            target_row = cursor.fetchone()
            if not target_row:
                raise ServiceError("Пользователь не найден.")
            target_login, target_role, target_status = target_row

            if target_role == "admin" and new_role_name != "admin" and target_status == "approved":
                cls._assert_not_last_active_admin(cursor, target_user_id)

            cursor.execute(
                "UPDATE dbo.Users SET role_id = ?, updated_at = SYSUTCDATETIME() WHERE user_id = ?",
                (role_id, target_user_id),
            )

        log_access_event("ROLE_CHANGED", user=caller.login, message=f"Роль пользователя [{target_login}] изменена на [{new_role_name}]", level=logging.INFO)
        AuditLogger.log(
            "ROLE_CHANGED",
            "SUCCESS",
            f"Роль пользователя [{target_login}] изменена на [{new_role_name}]",
            user_id=caller.user_id,
            user_login=target_login,
        )

    @classmethod
    def unlink_telegram(cls, caller: UserSession, target_user_id: int) -> None:
        """Отвязка Telegram-аккаунта пользователя администратором."""
        cls._assert_admin(caller)

        with get_cursor() as cursor:
            cursor.execute("SELECT login, telegram_chat_id FROM dbo.Users WHERE user_id = ?", (target_user_id,))
            target_row = cursor.fetchone()
            if not target_row:
                raise ServiceError("Пользователь не найден.")
            target_login = target_row[0]

            cursor.execute(
                "UPDATE dbo.Users SET telegram_chat_id = NULL, updated_at = SYSUTCDATETIME() WHERE user_id = ?",
                (target_user_id),
            )

        log_auth_event("TG_UNLINKED", user=caller.login, message=f"Telegram пользователя [{target_login}] отвязан администратором")
        AuditLogger.log(
            "TELEGRAM_UNLINKED_BY_ADMIN",
            "SUCCESS",
            f"Telegram пользователя [{target_login}] был отвязан администратором",
            user_id=caller.user_id,
            user_login=target_login,
        )

    @classmethod
    def set_user_blocked(cls, caller: UserSession, target_user_id: int, blocked: bool) -> None:
        """Блокировка или разблокировка пользователя."""
        cls._assert_admin(caller)

        if caller.user_id == target_user_id:
            raise ServiceError("Администратор не может заблокировать сам себя.")

        new_status = "blocked" if blocked else "approved"

        with get_cursor() as cursor:
            cursor.execute(
                "SELECT u.login, r.role_name, u.status FROM dbo.Users u JOIN dbo.Roles r ON u.role_id = r.role_id WHERE u.user_id = ?",
                (target_user_id,),
            )
            target_row = cursor.fetchone()
            if not target_row:
                raise ServiceError("Пользователь не найден.")
            target_login, target_role, target_status = target_row

            if blocked and target_role == "admin" and target_status == "approved":
                cls._assert_not_last_active_admin(cursor, target_user_id)

            cursor.execute(
                """
                UPDATE dbo.Users 
                SET status = ?, failed_attempts = 0, locked_until = NULL, updated_at = SYSUTCDATETIME() 
                WHERE user_id = ?
                """,
                (new_status, target_user_id),
            )

        event_code = "USER_BLOCKED" if blocked else "USER_UNBLOCKED"
        log_access_event(event_code, user=caller.login, message=f"Статус пользователя [{target_login}] изменен на [{new_status}]", level=logging.WARNING if blocked else logging.INFO)
        AuditLogger.log(
            event_code,
            "SUCCESS",
            f"Статус пользователя [{target_login}] изменен на [{new_status}]",
            user_id=caller.user_id,
            user_login=target_login,
        )

    @staticmethod
    def verify_admin_password(caller: UserSession, admin_password: str) -> None:
        """PAM-проверка: повторное подтверждение пароля для критических привилегированных операций."""
        UserService._assert_admin(caller)
        from app.security.hashing import verify_password
        from app.services.event_log_service import log_event

        with get_cursor() as cursor:
            cursor.execute("""
                SELECT u.password_hash FROM dbo.Users u JOIN dbo.Roles r ON r.role_id=u.role_id
                WHERE u.user_id=? AND u.login=? AND u.status='approved' AND r.role_name='admin';
            """, caller.user_id, caller.login)
            row = cursor.fetchone()
            if not row or not verify_password(row[0], admin_password):
                log_event(
                    category="ACCESS",
                    event_code="ACCESS_DENIED",
                    level="WARNING",
                    result="FAILURE",
                    user=caller,
                    message="Неверный пароль администратора при подтверждении привилегированной операции (PAM)",
                )
                raise AccessDeniedError("Неверный пароль администратора. Операция отклонена.")

    @staticmethod
    def _assert_not_last_active_admin(cursor, target_user_id: int) -> None:
        """Гарантирует, что в системе останется хотя бы один активный администратор."""
        cursor.execute(
            """
            SELECT COUNT(*)
            FROM dbo.Users u
            JOIN dbo.Roles r ON u.role_id = r.role_id
            WHERE r.role_name = 'admin' AND u.status = 'approved' AND u.user_id != ?;
            """,
            (target_user_id,),
        )
        other_admins = cursor.fetchone()[0]
        if other_admins == 0:
            raise ServiceError("Нельзя удалить, заблокировать или понизить последнего активного администратора системы.")

    @classmethod
    def delete_user(cls, caller: UserSession, target_user_id: int, admin_password: str | None = None) -> str:
        """
        Удаляет учетную запись пользователя (только admin).
        Проверяет PAM-подтверждение пароля (если передан), запрещает удаление себя,
        последнего активного администратора и пользователей с историей продаж.
        """
        cls._assert_admin(caller)

        if caller.user_id == target_user_id:
            raise ServiceError("Администратор не может удалить собственную учетную запись.")

        if admin_password is not None:
            cls.verify_admin_password(caller, admin_password)

        from app.services.event_log_service import log_event

        with get_cursor() as cursor:
            cursor.execute(
                """
                SELECT u.login, u.full_name, r.role_name, u.status
                FROM dbo.Users u
                JOIN dbo.Roles r ON u.role_id = r.role_id
                WHERE u.user_id = ?;
                """,
                (target_user_id,),
            )
            row = cursor.fetchone()
            if not row:
                raise ServiceError("Пользователь не найден.")
            target_login, target_name, target_role, target_status = row

            if target_role == "admin" and target_status == "approved":
                cls._assert_not_last_active_admin(cursor, target_user_id)

            # Проверка ссылочной целостности продаж (FK_Sales_Pharmacist без CASCADE)
            cursor.execute("SELECT COUNT(*) FROM dbo.Sales WHERE pharmacist_id = ?;", (target_user_id,))
            sales_cnt = cursor.fetchone()[0]
            if sales_cnt > 0:
                raise ServiceError(
                    f"Невозможно удалить пользователя «{target_login}»: в системе зарегистрировано "
                    f"{sales_cnt} оформленных им продаж. Используйте блокировку учетной записи."
                )

            cursor.execute("DELETE FROM dbo.Users WHERE user_id = ?;", (target_user_id,))

        log_event(
            category="ACCESS",
            event_code="USER_DELETED",
            level="WARNING",
            result="SUCCESS",
            user=caller,
            message=f"Удален пользователь [{target_login}] ({target_name}, роль {target_role})",
            details={
                "target_user_id": target_user_id,
                "deleted_login": target_login,
                "deleted_role": target_role,
            },
        )
        AuditLogger.log(
            "USER_DELETED",
            "WARNING",
            f"Удален пользователь [{target_login}] (ID={target_user_id}, роль={target_role})",
            user_id=caller.user_id,
            user_login=target_login,
        )
        return target_login

    @classmethod
    def get_roles(cls, caller: UserSession) -> list[dict[str, Any]]:
        """Возвращает список ролей."""
        with get_cursor() as cursor:
            cursor.execute("SELECT role_id, role_name, description FROM dbo.Roles ORDER BY role_id;")
            columns = [col[0] for col in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()]
