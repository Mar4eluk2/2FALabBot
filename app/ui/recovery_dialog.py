"""
Диалоговое окно восстановления доступа (сброс пароля и восстановление логина).
Реализует безопасные сценарии без раскрытия информации о существовании логинов в системе.
"""

from __future__ import annotations

import customtkinter as ctk
from app.services.recovery_service import RecoveryService
from app.services import ServiceError


class RecoveryDialog(ctk.CTkToplevel):
    def __init__(self, parent: ctk.CTk):
        super().__init__(parent)
        self.title("Восстановление доступа — ИС «Аптека»")
        self.geometry("540x520")
        self.resizable(False, False)

        self.transient(parent)
        self.grab_set()

        self._build_ui()

    def _build_ui(self) -> None:
        self.tabview = ctk.CTkTabview(self, corner_radius=10)
        self.tabview.pack(fill="both", expand=True, padx=15, pady=15)

        self.tab_pwd = self.tabview.add("Сброс пароля")
        self.tab_login = self.tabview.add("Забыли логин?")

        self._build_password_tab()
        self._build_login_tab()

    def _build_password_tab(self) -> None:
        # Шаг 1: Запрос кода
        lbl_step1 = ctk.CTkLabel(
            self.tab_pwd,
            text="Шаг 1: Укажите ваш логин",
            font=ctk.CTkFont(size=14, weight="bold"),
        )
        lbl_step1.pack(anchor="w", padx=20, pady=(10, 5))

        self.entry_login = ctk.CTkEntry(self.tab_pwd, placeholder_text="Логин", width=380)
        self.entry_login.pack(padx=20, pady=5)

        self.btn_send_code = ctk.CTkButton(
            self.tab_pwd,
            text="Отправить код в Telegram",
            command=self._on_send_code,
        )
        self.btn_send_code.pack(padx=20, pady=8)

        self.lbl_step1_msg = ctk.CTkLabel(
            self.tab_pwd,
            text="",
            font=ctk.CTkFont(size=12),
            wraplength=460,
            text_color="#10B981",
        )
        self.lbl_step1_msg.pack(padx=20, pady=5)

        # Шаг 2: Ввод кода и нового пароля
        lbl_step2 = ctk.CTkLabel(
            self.tab_pwd,
            text="Шаг 2: Введите код и новый пароль",
            font=ctk.CTkFont(size=14, weight="bold"),
        )
        lbl_step2.pack(anchor="w", padx=20, pady=(15, 5))

        self.entry_code = ctk.CTkEntry(self.tab_pwd, placeholder_text="Код из Telegram (6 цифр)", width=380)
        self.entry_code.pack(padx=20, pady=5)

        self.entry_new_pwd = ctk.CTkEntry(self.tab_pwd, placeholder_text="Новый пароль (≥12 симв., спецсимвол)", show="*", width=380)
        self.entry_new_pwd.pack(padx=20, pady=5)

        self.entry_confirm_pwd = ctk.CTkEntry(self.tab_pwd, placeholder_text="Подтверждение пароля", show="*", width=380)
        self.entry_confirm_pwd.pack(padx=20, pady=5)

        self.lbl_pwd_error = ctk.CTkLabel(
            self.tab_pwd,
            text="",
            font=ctk.CTkFont(size=12),
            wraplength=460,
            text_color="#EF4444",
        )
        self.lbl_pwd_error.pack(padx=20, pady=5)

        self.btn_confirm_reset = ctk.CTkButton(
            self.tab_pwd,
            text="Сохранить новый пароль",
            fg_color="#10B981",
            hover_color="#059669",
            command=self._on_confirm_reset,
        )
        self.btn_confirm_reset.pack(padx=20, pady=(10, 15))

    def _on_send_code(self) -> None:
        login = self.entry_login.get().strip()
        if not login:
            self.lbl_step1_msg.configure(text="Введите логин для отправки кода.", text_color="#EF4444")
            return

        try:
            msg = RecoveryService.request_password_recovery(login)
            self.lbl_step1_msg.configure(text=msg, text_color="#10B981")
            self.lbl_pwd_error.configure(text="")
        except Exception as e:
            self.lbl_step1_msg.configure(text=f"Ошибка: {e}", text_color="#EF4444")

    def _on_confirm_reset(self) -> None:
        login = self.entry_login.get().strip()
        code = self.entry_code.get().strip()
        p1 = self.entry_new_pwd.get()
        p2 = self.entry_confirm_pwd.get()

        if not login or not code or not p1:
            self.lbl_pwd_error.configure(text="Заполните логин, код и новый пароль.")
            return

        if p1 != p2:
            self.lbl_pwd_error.configure(text="Пароли не совпадают.")
            return

        try:
            RecoveryService.confirm_password_recovery(login, code, p1)
            self.lbl_pwd_error.configure(
                text="✅ Пароль успешно изменен! Теперь вы можете войти.",
                text_color="#10B981",
            )
            self.btn_confirm_reset.configure(state="disabled")
        except ServiceError as se:
            self.lbl_pwd_error.configure(text=str(se), text_color="#EF4444")
        except Exception as e:
            self.lbl_pwd_error.configure(text=f"Ошибка: {e}", text_color="#EF4444")

    def _build_login_tab(self) -> None:
        lbl_info = ctk.CTkLabel(
            self.tab_login,
            text=(
                "Если вы забыли логин, вы можете восстановить его через Telegram-бот.\n\n"
                "1. Нажмите кнопку ниже для получения одноразового проверочного кода.\n"
                "2. Отправьте боту в Telegram команду с этим кодом:\n"
                "   /recover_login КОД\n"
                "3. Бот ответит вам сообщением с вашим логином."
            ),
            font=ctk.CTkFont(size=13),
            justify="left",
            wraplength=460,
        )
        lbl_info.pack(padx=20, pady=(20, 15), anchor="w")

        self.btn_gen_login_code = ctk.CTkButton(
            self.tab_login,
            text="Получить проверочный код",
            command=self._on_gen_login_code,
        )
        self.btn_gen_login_code.pack(padx=20, pady=10)

        self.frame_code_box = ctk.CTkFrame(self.tab_login, corner_radius=8, fg_color="#1F2937")
        self.frame_code_box.pack(padx=20, pady=15, fill="x")

        self.lbl_login_code = ctk.CTkLabel(
            self.frame_code_box,
            text="—",
            font=ctk.CTkFont(size=24, weight="bold"),
            text_color="#60A5FA",
        )
        self.lbl_login_code.pack(pady=15)

        self.lbl_login_instruct = ctk.CTkLabel(
            self.tab_login,
            text="",
            font=ctk.CTkFont(size=12),
            wraplength=460,
            text_color="#9CA3AF",
        )
        self.lbl_login_instruct.pack(padx=20, pady=5)

    def _on_gen_login_code(self) -> None:
        try:
            code, exp = RecoveryService.generate_login_recovery_token()
            self.lbl_login_code.configure(text=code)
            self.lbl_login_instruct.configure(
                text=(
                    f"Код действителен 5 минут (до {exp.strftime('%H:%M:%S')} UTC).\n"
                    f"Отправьте боту команду:\n/recover_login {code}"
                ),
                text_color="#10B981",
            )
        except Exception as e:
            self.lbl_login_instruct.configure(text=f"Ошибка генерации: {e}", text_color="#EF4444")
