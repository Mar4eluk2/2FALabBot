"""Один поллер на токен и диагностика временных ошибок Telegram."""

import asyncio
import logging
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock

from telegram.error import BadRequest, Conflict, TimedOut

from bot import main as telegram_bot


def test_polling_lock_blocks_another_process_until_owner_releases_it(monkeypatch, tmp_path):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    code = (
        "from bot.main import _polling_lock\n"
        "with _polling_lock('synthetic-token') as acquired:\n"
        "    print(acquired)\n"
    )

    def another_process():
        return subprocess.check_output([sys.executable, "-B", "-c", code], text=True, timeout=10).strip()

    with telegram_bot._polling_lock("synthetic-token") as acquired:
        assert acquired
        assert another_process() == "False"
        with telegram_bot._polling_lock("different-token") as independent:
            assert independent
    assert another_process() == "True"


def test_duplicate_instance_waits_and_then_runs_the_bot(monkeypatch, tmp_path):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(telegram_bot, "config", SimpleNamespace(telegram_bot_token="test-token"))
    polling = Mock()
    monkeypatch.setattr(telegram_bot, "_run_polling", polling)
    monkeypatch.setattr(telegram_bot.time, "sleep", Mock(side_effect=StopIteration))

    with telegram_bot._polling_lock("test-token"):
        try:
            telegram_bot.main()
        except StopIteration:
            pass
    telegram_bot.time.sleep.assert_called_once_with(3)
    polling.assert_not_called()
    telegram_bot.main()
    polling.assert_called_once_with("test-token")


def test_polling_warning_is_throttled_and_handler_errors_remain_visible(monkeypatch):
    now = [0.0]
    monkeypatch.setattr(telegram_bot.time, "monotonic", lambda: now[0])
    log = Mock()
    monkeypatch.setattr(telegram_bot, "log_app_event", log)
    handler = telegram_bot._polling_error_handler()

    async def scenario():
        conflict = SimpleNamespace(error=Conflict("another getUpdates request"))
        await handler(None, conflict)
        now[0] = 30
        await handler(None, conflict)
        await handler(None, SimpleNamespace(error=TimedOut()))
        now[0] = 300
        await handler(None, conflict)
        await handler(object(), SimpleNamespace(error=BadRequest("callback failed")))

    asyncio.run(scenario())
    assert [call.args[0] for call in log.call_args_list] == [
        "BOT_POLLING_CONFLICT", "BOT_POLLING_NETWORK", "BOT_POLLING_CONFLICT", "BOT_ERROR",
    ]
    assert log.call_args_list[0].kwargs["level"] == logging.WARNING
    assert "другой экземпляр" in log.call_args_list[0].kwargs["message"]
    assert log.call_args_list[-1].kwargs["level"] == logging.ERROR
