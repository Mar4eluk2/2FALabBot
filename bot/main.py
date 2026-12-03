"""
Точка входа Telegram-бота двухфакторной аутентификации (ИС «Аптека»).
Запуск: python -m bot.main

Функции:
- Привязка Telegram-аккаунта: команда /start <КОД_ПРИВЯЗКИ>
- Отправка запроса на подтверждение 2FA с инлайн-кнопками «✅ Это я» и «❌ Не я»
- Восстановление логина: команда /recover_login <КОД>
- Отправка одноразовых кодов восстановления пароля
"""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from errno import EACCES, EAGAIN, EDEADLK
from hashlib import sha256
import logging
import os
import sys
import threading
import time
import uuid
from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.error import BadRequest, Conflict, NetworkError, RetryAfter
from telegram.request import HTTPXRequest
from telegram.ext import (
    Application,
    ApplicationBuilder,
    CommandHandler,
    CallbackQueryHandler,
    ContextTypes,
)

from app.config import config
from app.db.connection import DatabaseError, get_cursor
from app.services.event_log_service import flush_fallback_events, log_event
from app.logging_ import (
    setup_logging,
    log_app_event,
    install_global_excepthook,
)
from app.security.backup_crypto import state_directory
from app.security.tokens import hash_code

logger = logging.getLogger("app.bot")
POLLING_WARNING_INTERVAL = 300


@contextmanager
def _polling_lock(token: str):
    token_id = sha256(token.encode("utf-8")).hexdigest()
    directory = state_directory()
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / f"telegram-{token_id}.lock").open("ab") as handle:
        handle.seek(0)
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno not in (EACCES, EAGAIN, EDEADLK):
                raise
            yield False
        else:
            yield True


def _polling_error_handler():
    last_report: dict[str, float] = {}

    async def on_error(update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
        error = context.error
        if update is None and isinstance(error, Conflict):
            code = "BOT_POLLING_CONFLICT"
            if "webhook" in str(error).casefold():
                message = "Telegram отклонил получение обновлений: для бота настроен вебхук."
            else:
                message = "Telegram отклонил получение обновлений: их уже запрашивает другой экземпляр бота."
        elif update is None and isinstance(error, RetryAfter):
            code, message = "BOT_POLLING_RATE_LIMIT", "Telegram временно ограничил получение обновлений."
        elif update is None and isinstance(error, NetworkError) and not isinstance(error, BadRequest):
            code, message = "BOT_POLLING_NETWORK", "Связь с Telegram временно недоступна. Бот повторяет запрос."
        else:
            log_app_event("BOT_ERROR", message="Ошибка в Telegram-боте.",
                          level=logging.ERROR, exc_info=error, source="bot")
            return

        now = time.monotonic()
        if code not in last_report or now - last_report[code] >= POLLING_WARNING_INTERVAL:
            last_report[code] = now
            log_app_event(code, message=message, level=logging.WARNING, result="FAILURE",
                          details={"exception_type": type(error).__name__}, source="bot")

    return on_error


async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Обработка команды /start и /start <КОД_ПРИВЯЗКИ>."""
    if not update.effective_message or not update.effective_chat:
        return

    chat_id = update.effective_chat.id
    args = context.args

    # Если передан аргумент — это код привязки
    if args and len(args) > 0:
        link_code = args[0].strip().upper()

        try:
            with get_cursor() as cursor:
                # Ищем неиспользованный и не истекший код
                cursor.execute(
                    """
                    SELECT c.code_id, c.user_id, u.login, u.full_name
                    FROM dbo.TelegramLinkCodes c
                    JOIN dbo.Users u ON c.user_id = u.user_id
                    WHERE c.code = ? AND c.is_used = 0 AND c.expires_at > SYSUTCDATETIME();
                    """,
                    (link_code,),
                )
                row = cursor.fetchone()

                if not row:
                    await update.effective_message.reply_text(
                        "❌ <b>Ошибка привязки</b>\n\n"
                        "Неверный или просроченный код привязки.\n"
                        "Пожалуйста, сформируйте новый код в окне приложения.",
                        parse_mode="HTML",
                    )
                    return

                code_id, user_id, user_login, full_name = row

                # Проверяем, не привязан ли уже этот chat_id к другому пользователю
                cursor.execute(
                    "SELECT user_id, login FROM dbo.Users WHERE telegram_chat_id = ? AND user_id != ?",
                    (chat_id, user_id),
                )
                existing = cursor.fetchone()
                if existing:
                    # Отвязываем от старого, чтобы привязать к новому
                    cursor.execute("UPDATE dbo.Users SET telegram_chat_id = NULL WHERE user_id = ?", (existing[0],))

                # Привязываем chat_id к пользователю и помечаем код использованным
                cursor.execute(
                    "UPDATE dbo.Users SET telegram_chat_id = ?, updated_at = SYSUTCDATETIME() WHERE user_id = ?",
                    (chat_id, user_id),
                )
                cursor.execute(
                    "UPDATE dbo.TelegramLinkCodes SET is_used = 1 WHERE code_id = ?",
                    (code_id,),
                )

            log_event("AUTH", "TG_LINKED", result="SUCCESS", user=user_id, actor_login=user_login,
                      message="Telegram привязан к учётной записи.", auth_method="telegram", source="bot",
                      details={"previous_user_id": existing[0]} if existing else None)

            await update.effective_message.reply_text(
                f"✅ <b>Telegram успешно привязан!</b>\n\n"
                f"Учетная запись: <b>{user_login}</b> ({full_name})\n\n"
                f"Теперь при входе в систему вы будете получать сюда уведомления "
                f"с кнопками подтверждения входа.",
                parse_mode="HTML",
            )
        except Exception as e:
            if not isinstance(e, DatabaseError):
                logger.error("Ошибка при обработке привязки: %s", type(e).__name__)
            await update.effective_message.reply_text("❌ Внутренняя ошибка при привязке. Попробуйте позже.")
        return

    # Если команда без аргументов
    await update.effective_message.reply_text(
        "👋 <b>Бот двухфакторной аутентификации ИС «Аптека»</b>\n\n"
        "Этот бот обеспечивает защиту вашего аккаунта при помощи 2FA.\n\n"
        "📌 <b>Для привязки аккаунта:</b>\n"
        "Отправьте команду:\n"
        "<code>/start ВАШ_КОД</code>\n"
        "<i>(Код привязки отображается при регистрации или в приложении)</i>\n\n"
        "📌 <b>Для восстановления логина:</b>\n"
        "<code>/recover_login КОД</code>",
        parse_mode="HTML",
    )


async def cmd_recover_login(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Обработка команды /recover_login <КОД>."""
    if not update.effective_message or not update.effective_chat:
        return

    chat_id = update.effective_chat.id
    args = context.args

    if not args or len(args) == 0:
        await update.effective_message.reply_text(
            "⚠️ Пожалуйста, укажите код подтверждения из приложения:\n"
            "<code>/recover_login КОД</code>",
            parse_mode="HTML",
        )
        return

    code = args[0].strip().upper()
    c_hash = hash_code(code)

    try:
        with get_cursor() as cursor:
            # 1. Проверяем валидность кода в RecoveryCodes
            cursor.execute(
                """
                SELECT recovery_id FROM dbo.RecoveryCodes
                WHERE code_hash = ? AND code_type = 'login' AND is_used = 0 
                  AND expires_at > SYSUTCDATETIME();
                """,
                (c_hash,),
            )
            code_row = cursor.fetchone()

            if not code_row:
                await update.effective_message.reply_text(
                    "❌ Неверный или истекший проверочный код. Запросите новый код в окне входа приложения.",
                )
                return

            recovery_id = code_row[0]

            # 2. Ищем пользователя по chat_id отправителя
            cursor.execute(
                "SELECT user_id, login, full_name FROM dbo.Users WHERE telegram_chat_id = ?;",
                (chat_id,),
            )
            user_row = cursor.fetchone()

            if not user_row:
                await update.effective_message.reply_text(
                    "❌ Данный Telegram-аккаунт не привязан ни к одной учетной записи в системе.\n"
                    "Обратитесь к администратору аптеки.",
                )
                return

            uid, ulogin, ufull_name = user_row

            # Помечаем код использованным
            cursor.execute("UPDATE dbo.RecoveryCodes SET is_used = 1 WHERE recovery_id = ?", (recovery_id,))

        log_event("AUTH", "LOGIN_RECOVERED_VIA_TELEGRAM", result="SUCCESS", user=uid, actor_login=ulogin,
                  message="Логин восстановлен через Telegram.", auth_method="telegram", source="bot")

        await update.effective_message.reply_text(
            f"🔐 <b>Восстановление логина</b>\n\n"
            f"Уважаемый(-ая) {ufull_name}!\n"
            f"Ваш логин для входа в ИС «Аптека»: <code>{ulogin}</code>\n\n"
            f"Никому не передавайте ваши учетные данные.",
            parse_mode="HTML",
        )

    except Exception as e:
        if not isinstance(e, DatabaseError):
            logger.error("Ошибка при восстановлении логина: %s", type(e).__name__)
        await update.effective_message.reply_text("❌ Внутренняя ошибка сервера при обработке запроса.")


async def handle_challenge_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Обработка нажатий на инлайн-кнопки «✅ Это я» и «❌ Не я»."""
    query = update.callback_query
    if not query or not query.data or not query.message or not update.effective_chat:
        return

    await query.answer()

    data = query.data
    # Формат: 2fa:approve:<challenge_id> или 2fa:deny:<challenge_id>
    parts = data.split(":")
    if len(parts) != 3 or parts[0] != "2fa":
        return

    action = parts[1]
    challenge_id_str = parts[2]

    try:
        cid = uuid.UUID(challenge_id_str)
    except ValueError:
        await query.edit_message_text("❌ Некорректный идентификатор запроса.")
        return

    chat_id = update.effective_chat.id

    try:
        with get_cursor() as cursor:
            # Проверяем, что запрос существует, находится в статусе pending и принадлежит пользователю с этим chat_id
            cursor.execute(
                """
                SELECT c.status, c.expires_at, u.user_id, u.login, u.telegram_chat_id
                FROM dbo.LoginChallenges c
                JOIN dbo.Users u ON c.user_id = u.user_id
                WHERE c.challenge_id = ?;
                """,
                (cid,),
            )
            row = cursor.fetchone()

            if not row:
                await query.edit_message_text("❌ Запрос на подтверждение не найден.")
                return

            status, expires_at, uid, ulogin, user_chat_id = row

            # Проверка безопасности: запрос может одобрить ТОЛЬКО владелец аккаунта
            if user_chat_id != chat_id:
                await query.edit_message_text("⛔ Доступ запрещен: вы не являетесь владельцем этого запроса.")
                return

            if status != "pending":
                await query.edit_message_text(f"ℹ️ Данный запрос уже был обработан со статусом: {status}.")
                return

            new_status = "approved" if action == "approve" else "denied"

            cursor.execute(
                """
                UPDATE dbo.LoginChallenges
                SET status = ?, resolved_at = SYSUTCDATETIME()
                WHERE challenge_id = ? AND status = 'pending' AND expires_at > SYSUTCDATETIME();
                """,
                (new_status, cid),
            )
            if cursor.rowcount != 1:
                await query.answer("Запрос уже обработан или просрочен.")
                return

        if new_status == "approved":
            log_event("AUTH", "2FA_CONFIRMED", "INFO", "SUCCESS", user=uid, actor_login=ulogin,
                      message="Вход подтверждён в Telegram.", auth_method="telegram", source="bot")
            await query.edit_message_text(
                "✅ <b>Вход успешно подтвержден!</b>\n\n"
                "Вы предоставили доступ в систему «Аптека». Окно приложения разблокировано.",
                parse_mode="HTML",
            )
        else:
            log_event("AUTH", "2FA_DENIED", "WARNING", "FAILURE", user=uid, actor_login=ulogin,
                      message="Вход отклонён в Telegram.", auth_method="telegram", source="bot")
            await query.edit_message_text(
                "❌ <b>Попытка входа отклонена!</b>\n\n"
                "Доступ заблокирован. Если эту попытку совершали не вы, немедленно смените пароль!",
                parse_mode="HTML",
            )

    except Exception as e:
        if not isinstance(e, DatabaseError):
            logger.error("Ошибка при обработке кнопки 2FA: %s", type(e).__name__)
        await query.edit_message_text("❌ Внутренняя ошибка обработки ответа.")


async def background_poller(app: Application) -> None:
    """
    Фоновый воркер, опрашивающий БД каждые 1.5 секунды:
    1. Рассылка 2FA-челленджей пользователям в Telegram;
    2. Рассылка кодов восстановления пароля;
    3. Автоматическое погашение просроченных челленджей (TTL 2 мин).
    """
    logger.info("Фоновый поллер БД запущен.")
    while True:
        try:
            with get_cursor() as cursor:
                # 1. Новые 2FA-челленджи для пользователей с привязанным Telegram
                cursor.execute(
                    """
                    SELECT c.challenge_id, u.telegram_chat_id, u.login, c.ip_address, c.expires_at
                    FROM dbo.LoginChallenges c
                    JOIN dbo.Users u ON c.user_id = u.user_id
                    WHERE c.status = 'pending' AND c.is_notified = 0 
                      AND c.expires_at > SYSUTCDATETIME() AND u.telegram_chat_id IS NOT NULL;
                    """
                )
                pending_challenges = cursor.fetchall()

                for ch in pending_challenges:
                    cid, chat_id, ulogin, ip_addr, exp_time = ch
                    keyboard = [
                        [
                            InlineKeyboardButton("✅ Это я", callback_data=f"2fa:approve:{cid}"),
                            InlineKeyboardButton("❌ Не я", callback_data=f"2fa:deny:{cid}"),
                        ]
                    ]
                    reply_markup = InlineKeyboardMarkup(keyboard)

                    text = (
                        f"🔔 <b>Попытка входа в ИС «Аптека»!</b>\n\n"
                        f"Логин: <b>{ulogin}</b>\n"
                        f"IP-адрес: <code>{ip_addr or 'Не определен'}</code>\n"
                        f"Срок подтверждения: <b>2 минуты</b>\n\n"
                        f"Это действие совершаете вы?"
                    )

                    try:
                        await app.bot.send_message(
                            chat_id=chat_id,
                            text=text,
                            reply_markup=reply_markup,
                            parse_mode="HTML",
                        )
                        cursor.execute(
                            "UPDATE dbo.LoginChallenges SET is_notified = 1 WHERE challenge_id = ?",
                            (cid,),
                        )
                    except Exception as send_err:
                        logger.error("Не удалось отправить запрос 2FA: %s", type(send_err).__name__)

                # 2. Неотправленные коды восстановления пароля
                cursor.execute(
                    """
                    SELECT r.recovery_id, r.code_plain, u.telegram_chat_id, u.login
                    FROM dbo.RecoveryCodes r
                    JOIN dbo.Users u ON r.user_id = u.user_id
                    WHERE r.code_type = 'password' AND r.is_sent = 0 AND r.is_used = 0 
                      AND r.expires_at > SYSUTCDATETIME() AND u.telegram_chat_id IS NOT NULL;
                    """
                )
                pending_recovery = cursor.fetchall()

                for rec in pending_recovery:
                    rec_id, plain_code, chat_id, ulogin = rec
                    msg = (
                        f"🔑 <b>Сброс пароля в ИС «Аптека»</b>\n\n"
                        f"Для учетной записи: <b>{ulogin}</b>\n"
                        f"Ваш одноразовый код: <code>{plain_code}</code>\n\n"
                        f"Срок действия кода: <b>5 минут</b>.\n"
                        f"Никому не сообщайте этот код!"
                    )
                    try:
                        await app.bot.send_message(
                            chat_id=chat_id,
                            text=msg,
                            parse_mode="HTML",
                        )
                        # Стираем открытый код из БД и ставим is_sent = 1
                        cursor.execute(
                            "UPDATE dbo.RecoveryCodes SET is_sent = 1, code_plain = NULL WHERE recovery_id = ?",
                            (rec_id,),
                        )
                    except Exception as send_err:
                        logger.error("Не удалось отправить сообщение восстановления: %s", type(send_err).__name__)

                cursor.execute("""
                    UPDATE c SET status = 'expired'
                    OUTPUT INSERTED.user_id, u.login
                    FROM dbo.LoginChallenges c
                    JOIN dbo.Users u ON c.user_id = u.user_id
                    WHERE c.status = 'pending' AND c.expires_at <= SYSUTCDATETIME();
                """)
                expired_challenges = cursor.fetchall()

            for exp_uid, exp_login in expired_challenges:
                log_event("AUTH", "2FA_EXPIRED", "WARNING", "FAILURE", user=exp_uid, actor_login=exp_login,
                          message="Истёк срок подтверждения 2FA.", auth_method="telegram", source="bot")

        except Exception as poll_err:
            if not isinstance(poll_err, DatabaseError):
                logger.error("Ошибка в цикле поллера Telegram-бота: %s", type(poll_err).__name__)

        await asyncio.sleep(1.5)


async def _replay_events() -> None:
    while True:
        await asyncio.to_thread(flush_fallback_events)
        await asyncio.sleep(30)


async def post_init(application: Application) -> None:
    """Хук инициализации приложения Telegram: запуск фонового поллера БД."""
    asyncio.create_task(background_poller(application))
    if __name__ == "__main__":
        asyncio.create_task(_replay_events())
    bot_info = await application.bot.get_me()
    logger.info("Бот успешно авторизован в Telegram: @%s (ID: %s)", bot_info.username, bot_info.id)


def main() -> None:
    token = config.telegram_bot_token
    if not token or token == "YOUR_TELEGRAM_BOT_TOKEN_HERE":
        logger.error(
            "TELEGRAM_BOT_TOKEN не задан в .env файле!\n"
            "Получите токен бота у @BotFather в Telegram и укажите его в .env."
        )
        sys.exit(1)

    while True:
        with _polling_lock(token) as acquired:
            if acquired:
                _run_polling(token)
                return
        time.sleep(3)


def _run_polling(token: str) -> None:
    proxy = config.telegram_proxy

    request = HTTPXRequest(
        connect_timeout=30.0,
        read_timeout=30.0,
        write_timeout=30.0,
        pool_timeout=30.0,
        proxy=proxy,
    )

    app = (
        ApplicationBuilder()
        .token(token)
        .request(request)
        .post_init(post_init)
        .build()
    )

    # Регистрация обработчиков
    app.add_error_handler(_polling_error_handler())
    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("recover_login", cmd_recover_login))
    app.add_handler(CallbackQueryHandler(handle_challenge_callback))

    log_app_event("BOT_START", message="Запуск процесса Telegram-бота 2FA", source="bot")
    logger.info("Запуск поллинга Telegram-бота...")
    try:
        signal_options = {} if threading.current_thread() is threading.main_thread() else {"stop_signals": None}
        app.run_polling(drop_pending_updates=False, **signal_options)
    finally:
        log_app_event("BOT_STOP", message="Остановка процесса Telegram-бота 2FA", source="bot")


if __name__ == "__main__":
    setup_logging(prefix="bot_")
    install_global_excepthook(source="bot")
    main()
