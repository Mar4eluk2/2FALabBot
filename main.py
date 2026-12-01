"""
Единая точка входа для запуска ИС «Аптека» и Telegram-бота.
Запускает Telegram-бот в фоновом потоке и открывает главное GUI-окно.
"""

from __future__ import annotations

import logging
import multiprocessing
import sys
import threading
import time

from app.logging_ import (
    setup_logging,
    log_app_event,
    install_global_excepthook,
)

# Обязательная поддержка freeze_support для скомпилированных PyInstaller .exe на Windows
if getattr(sys, "frozen", False):
    multiprocessing.freeze_support()

setup_logging()
install_global_excepthook()
logger = logging.getLogger("app")


def run_telegram_bot_thread() -> None:
    """Запуск Telegram-бота в отдельном потоке с собственным циклом событий asyncio."""
    logger.info("Инициализация фонового потока Telegram-бота...")
    try:
        import asyncio
        from bot.main import main as bot_main

        # Создаем и устанавливаем изолированный event loop для этого потока
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        bot_main()
    except Exception as e:
        logger.error("Ошибка в работе Telegram-бота: %s", e)


def main() -> None:
    from app.services.backup_schedule import maintenance_worker, run_maintenance

    if sys.argv[1:] == ["--backup-worker"]:
        run_maintenance()
        return
    if len(sys.argv) == 4 and sys.argv[1] == "--unpack-app-backup":
        from contextlib import suppress
        from pathlib import Path
        from app.security.backup_crypto import decrypt_into

        target = Path(sys.argv[3])
        with target.open("xb") as output:
            try:
                decrypt_into(Path(sys.argv[2]), b"A", output)
            except Exception:
                output.close()
                with suppress(OSError):
                    target.unlink()
                raise
        return

    log_app_event("APP_START", message="Запуск приложения ИС «Аптека»")
    logger.info("Запуск ИС «Аптека»...")

    # Контроль целостности ПО и последовательности журнала при запуске
    try:
        from app.security.integrity import verify_integrity
        verify_integrity()
    except Exception as int_err:
        logger.warning("Ошибка запуска проверки целостности: %s", int_err)

    # 1. Запуск Telegram-бота в фоновом потоке (daemon=True)
    bot_thread = threading.Thread(
        target=run_telegram_bot_thread,
        name="TelegramBotWorker",
        daemon=True,
    )
    bot_thread.start()

    # Небольшая пауза, чтобы бот успел отправить первый getMe
    time.sleep(0.5)

    # 2. Запуск CustomTkinter GUI в основном потоке приложения
    try:
        from app.ui.auth_window import AuthWindow
        with maintenance_worker():
            gui_app = AuthWindow()
            gui_app.mainloop()
    except Exception as e:
        log_app_event("UNHANDLED_EXCEPTION", message=f"Критическая ошибка GUI: {e}", level=logging.CRITICAL, exc_info=e)
        logger.critical("Критическая ошибка GUI: %s", e)
        sys.exit(1)
    finally:
        log_app_event("APP_STOP", message="Завершение работы приложения ИС «Аптека»")


if __name__ == "__main__":
    main()
