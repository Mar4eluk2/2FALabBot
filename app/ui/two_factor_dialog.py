"""
Модальное диалоговое окно ожидания двухфакторного подтверждения через Telegram.
Таймер обратного отсчета (120 секунд), поллинг статуса в БД через AuthService.
"""

from __future__ import annotations

import datetime
from typing import Callable
import customtkinter as ctk

from app.services.auth_service import AuthService
from app.services.event_log_service import log_event
from app.services import UserSession


class TwoFactorDialog(ctk.CTkToplevel):
    def __init__(
        self,
        parent: ctk.CTk,
        challenge_id: str,
        expires_at: datetime.datetime,
        on_success: Callable[[UserSession], None],
        on_cancel: Callable[[], None] | None = None,
    ):
        super().__init__(parent)
        self.challenge_id = challenge_id
        self.expires_at = expires_at
        self.on_success = on_success
        self.on_cancel = on_cancel

        self.title("Двухфакторная аутентификация (2FA)")
        self.geometry("460x360")
        self.resizable(False, False)

        # Модальный режим
        self.transient(parent)
        self.grab_set()

        self._is_active = True
        self._build_ui()
        self._poll()

    def _build_ui(self) -> None:
        self.container = ctk.CTkFrame(self, corner_radius=12)
        self.container.pack(fill="both", expand=True, padx=20, pady=20)

        # Иконка / Заголовок
        self.lbl_title = ctk.CTkLabel(
            self.container,
            text="📱 Подтверждение в Telegram",
            font=ctk.CTkFont(size=18, weight="bold"),
        )
        self.lbl_title.pack(pady=(15, 10))

        self.lbl_info = ctk.CTkLabel(
            self.container,
            text=(
                "В ваш привязанный Telegram-бот отправлен запрос на вход.\n\n"
                "Откройте бот и нажмите кнопку:\n"
                "«✅ Это я»"
            ),
            font=ctk.CTkFont(size=13),
            justify="center",
        )
        self.lbl_info.pack(pady=10, padx=15)

        # Индикатор таймера
        self.lbl_timer = ctk.CTkLabel(
            self.container,
            text="Осталось времени: 120 с",
            font=ctk.CTkFont(size=15, weight="bold"),
            text_color="#3B82F6",
        )
        self.lbl_timer.pack(pady=15)

        # Статус
        self.lbl_status = ctk.CTkLabel(
            self.container,
            text="Ожидание нажатия кнопки в боте...",
            font=ctk.CTkFont(size=12, slant="italic"),
            text_color="#9CA3AF",
        )
        self.lbl_status.pack(pady=5)

        # Кнопка отмены
        self.btn_cancel = ctk.CTkButton(
            self.container,
            text="Отмена",
            fg_color="#EF4444",
            hover_color="#DC2626",
            command=self._cancel,
        )
        self.btn_cancel.pack(pady=(20, 10))

        self.protocol("WM_DELETE_WINDOW", self._cancel)

    def _poll(self) -> None:
        if not self._is_active:
            return

        # Расчет оставшегося времени
        now_utc = datetime.datetime.now(datetime.timezone.utc)
        exp = self.expires_at if self.expires_at.tzinfo else self.expires_at.replace(tzinfo=datetime.timezone.utc)
        seconds_left = int((exp - now_utc).total_seconds())

        if seconds_left <= 0:
            self.lbl_timer.configure(text="Время истекло!", text_color="#EF4444")
            self.lbl_status.configure(text="Запрос аннулирован по таймауту (2 мин).")
            self.btn_cancel.configure(text="Закрыть")
            self._is_active = False
            return

        self.lbl_timer.configure(text=f"Осталось времени: {seconds_left} с")

        # Проверка статуса в БД
        try:
            status, session = AuthService.check_challenge_status(self.challenge_id)
            if status == "approved" and session:
                self._is_active = False
                self.lbl_status.configure(text="✅ Вход подтвержден!", text_color="#10B981")
                self.after(500, lambda: self._handle_success(session))
                return
            elif status == "denied":
                self._is_active = False
                self.lbl_status.configure(text="❌ Вход отклонен в Telegram-боте!", text_color="#EF4444")
                self.btn_cancel.configure(text="Закрыть")
                return
            elif status == "expired":
                self._is_active = False
                self.lbl_status.configure(text="❌ Запрос просрочен.", text_color="#EF4444")
                self.btn_cancel.configure(text="Закрыть")
                return
        except Exception as e:
            self.lbl_status.configure(text=f"Ошибка проверки статуса: {e}", text_color="#EF4444")

        # Повторяем через 1.2 секунды
        self.after(1200, self._poll)

    def _handle_success(self, session: UserSession) -> None:
        log_event("AUTH", "LOGIN_SUCCESS", result="SUCCESS", user=session, auth_method="telegram",
                  message="Вход выполнен после подтверждения 2FA.")
        self.destroy()
        self.on_success(session)

    def _cancel(self) -> None:
        self._is_active = False
        self.destroy()
        if self.on_cancel:
            self.on_cancel()
