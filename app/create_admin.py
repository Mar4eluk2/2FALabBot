"""
CLI-утилита создания учетной записи администратора безопасности.
Запуск: python -m app.create_admin

Пароль администратора запрашивается интерактивно (без эхо-печати)
и валидируется на строгое соответствие политике сложности паролей.
Хеширование выполняется через Argon2id.
"""

from __future__ import annotations

import getpass
import sys

from app.db.connection import get_cursor, test_connection
from app.db.audit import AuditLogger
from app.logging_ import setup_logging, log_auth_event
from app.security.hashing import hash_password
from app.security.passwords import validate_password
from app.security.tokens import generate_telegram_link_code, calculate_expiry


def main() -> None:
    print("=" * 60)
    print("  Инициализация учетной записи Администратора (ИС «Аптека»)")
    print("=" * 60)

    # Проверка соединения с базой данных
    ok, msg = test_connection()
    if not ok:
        print(f"\n[ОШИБКА] Не удалось подключиться к базе данных:\n{msg}")
        print("Убедитесь, что MS SQL Server запущен, скрипты db/ выполнены и параметры в .env верны.")
        sys.exit(1)

    # Ввод ФИО
    default_name = "Администратор Безопасности"
    full_name_input = input(f"Введите ФИО администратора [{default_name}]: ").strip()
    full_name = full_name_input if full_name_input else default_name

    # Ввод логина
    default_login = "admin"
    login_input = input(f"Введите логин администратора [{default_login}]: ").strip()
    login = login_input if login_input else default_login

    # Интерактивный ввод пароля с валидацией сложности
    while True:
        password = getpass.getpass("\nВведите надежный пароль администратора: ")
        confirm_password = getpass.getpass("Подтвердите пароль: ")

        if password != confirm_password:
            print("\n[!] Пароли не совпадают. Повторите ввод.")
            continue

        is_valid, errors = validate_password(password, login=login)
        if not is_valid:
            print("\n[!] Пароль не удовлетворяет политике сложности:")
            for err in errors:
                print(f"  - {err}")
            continue

        break

    # Хеширование пароля Argon2id
    pwd_hash = hash_password(password)

    try:
        with get_cursor() as cursor:
            # Получаем id роли admin
            cursor.execute("SELECT role_id FROM dbo.Roles WHERE role_name = 'admin';")
            role_row = cursor.fetchone()
            if not role_row:
                print("\n[ОШИБКА] Роль 'admin' не найдена в базе данных. Выполните скрипт db/05_seed.sql!")
                sys.exit(1)
            admin_role_id = role_row[0]

            # Проверяем, существует ли уже такой логин
            cursor.execute("SELECT user_id FROM dbo.Users WHERE login = ?;", (login,))
            existing = cursor.fetchone()

            if existing:
                user_id = existing[0]
                cursor.execute(
                    """
                    UPDATE dbo.Users
                    SET full_name = ?, password_hash = ?, role_id = ?, status = 'approved',
                        failed_attempts = 0, locked_until = NULL, updated_at = SYSUTCDATETIME()
                    WHERE user_id = ?;
                    """,
                    (full_name, pwd_hash, admin_role_id, user_id),
                )
                action_text = "обновлена"
            else:
                cursor.execute(
                    """
                    INSERT INTO dbo.Users (full_name, login, password_hash, role_id, status, failed_attempts)
                    OUTPUT INSERTED.user_id
                    VALUES (?, ?, ?, ?, 'approved', 0);
                    """,
                    (full_name, login, pwd_hash, admin_role_id),
                )
                user_id = cursor.fetchone()[0]
                action_text = "создана"

            # Генерируем код привязки Telegram
            link_code = generate_telegram_link_code(8)
            expires_at = calculate_expiry(minutes=10)

            cursor.execute(
                """
                INSERT INTO dbo.TelegramLinkCodes (user_id, code, expires_at, is_used)
                VALUES (?, ?, ?, 0);
                """,
                (user_id, link_code, expires_at),
            )

        log_auth_event("TG_LINK_CODE_CREATED", user=login, message="Сгенерирован код привязки Telegram для администратора")
        AuditLogger.log(
            "ADMIN_INITIALIZED",
            "SUCCESS",
            f"Учетная запись администратора [{login}] успешно {action_text}",
            user_id=user_id,
            user_login=login,
        )

        print("\n" + "=" * 60)
        print(f"✅ Учетная запись администратора успешно {action_text}!")
        print(f"   ФИО:   {full_name}")
        print(f"   Логин: {login}")
        print(f"   Роль:  admin")
        print(f"   Статус: approved")
        print("=" * 60)
        print(f"📌 Код для привязки Telegram-бота: {link_code} (действителен 10 минут)")
        print(f"   Отправьте боту команду: /start {link_code}")
        print("=" * 60 + "\n")

    except Exception as e:
        print(f"\n[ОШИБКА] Не удалось создать администратора: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
