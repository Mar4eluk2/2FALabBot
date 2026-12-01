"""
Окно входа и первичной регистрации в ИС «Аптека».
Реализует:
- Вход по логину/паролю с запуском 2FA-диалога подтверждения в Telegram;
- Прямой вход через Google OAuth 2.0 (InstalledAppFlow);
- Регистрацию новых пользователей с проверкой сложности пароля и выдачей 8-символьного кода привязки Telegram;
- Переход к восстановлению пароля и логина.
"""

from __future__ import annotations

from tkinter import messagebox
import customtkinter as ctk

from app.logging_ import (
    setup_logging,
    log_app_event,
    install_global_excepthook,
    attach_gui_exception_handler,
)
from app.services import UserSession, ServiceError, AuthenticationError, AccountLockedError
from app.services.auth_service import AuthService
from app.services.oauth_service import GoogleAuthService
from app.ui.two_factor_dialog import TwoFactorDialog
from app.ui.recovery_dialog import RecoveryDialog
from app.ui.main_window import MainWindow

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")


class AuthWindow(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Аутентификация — ИС «Аптека»")
        self.geometry("500x640")
        self.resizable(False, False)

        attach_gui_exception_handler(self)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        self._build_ui()

    def _on_close(self) -> None:
        log_app_event("APP_STOP", message="Завершение работы приложения ИС «Аптека»")
        self.destroy()

    def _build_ui(self) -> None:
        # Заголовок
        lbl_head = ctk.CTkLabel(
            self,
            text="💊 Информационная система «Аптека»",
            font=ctk.CTkFont(size=20, weight="bold"),
        )
        lbl_head.pack(pady=(25, 5))

        lbl_subhead = ctk.CTkLabel(
            self,
            text="Модуль защищенной аутентификации и 2FA",
            font=ctk.CTkFont(size=13),
            text_color="#9CA3AF",
        )
        lbl_subhead.pack(pady=(0, 15))

        # Вкладки Вход / Регистрация
        self.tabs = ctk.CTkTabview(self, width=440, corner_radius=10)
        self.tabs.pack(fill="both", expand=True, padx=25, pady=(0, 20))

        self.tab_login = self.tabs.add("Вход")
        self.tab_register = self.tabs.add("Регистрация")

        self._build_login_tab()
        self._build_register_tab()

    def _build_login_tab(self) -> None:
        container = ctk.CTkFrame(self.tab_login, fg_color="transparent")
        container.pack(fill="both", expand=True, padx=15, pady=10)

        # Логин
        ctk.CTkLabel(container, text="Логин:", font=ctk.CTkFont(size=13, weight="bold")).pack(anchor="w", pady=(5, 2))
        self.entry_login = ctk.CTkEntry(container, placeholder_text="Введите логин", height=38)
        self.entry_login.pack(fill="x", pady=(0, 10))

        # Пароль
        ctk.CTkLabel(container, text="Пароль:", font=ctk.CTkFont(size=13, weight="bold")).pack(anchor="w", pady=(5, 2))
        self.entry_password = ctk.CTkEntry(container, placeholder_text="Введите пароль", show="*", height=38)
        self.entry_password.pack(fill="x", pady=(0, 5))

        # Ошибка входа
        self.lbl_login_err = ctk.CTkLabel(
            container,
            text="",
            font=ctk.CTkFont(size=12),
            wraplength=380,
            text_color="#EF4444",
        )
        self.lbl_login_err.pack(pady=4)

        # Кнопка входа
        self.btn_login = ctk.CTkButton(
            container,
            text="Войти по паролю (2FA)",
            height=40,
            font=ctk.CTkFont(size=14, weight="bold"),
            command=self._on_password_login,
        )
        self.btn_login.pack(fill="x", pady=(5, 10))

        # Разделитель
        sep_box = ctk.CTkFrame(container, fg_color="transparent")
        sep_box.pack(fill="x", pady=6)
        ctk.CTkFrame(sep_box, height=1, fg_color="#374151").pack(side="left", fill="x", expand=True)
        ctk.CTkLabel(sep_box, text=" ИЛИ ", font=ctk.CTkFont(size=11), text_color="#6B7280").pack(side="left", padx=5)
        ctk.CTkFrame(sep_box, height=1, fg_color="#374151").pack(side="left", fill="x", expand=True)

        # Кнопка входа через Google
        self.btn_google = ctk.CTkButton(
            container,
            text="🌐 Войти через Google OAuth 2.0",
            height=38,
            fg_color="#EA4335",
            hover_color="#DC2626",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._on_google_login,
        )
        self.btn_google.pack(fill="x", pady=5)

        # Ссылка на восстановление
        self.btn_recovery = ctk.CTkButton(
            container,
            text="Забыли пароль или логин?",
            fg_color="transparent",
            hover_color="#1F2937",
            text_color="#60A5FA",
            font=ctk.CTkFont(size=12, underline=True),
            command=self._open_recovery_dialog,
        )
        self.btn_recovery.pack(pady=(12, 0))

    def _build_register_tab(self) -> None:
        container = ctk.CTkFrame(self.tab_register, fg_color="transparent")
        container.pack(fill="both", expand=True, padx=15, pady=10)

        ctk.CTkLabel(container, text="ФИО сотрудника:", font=ctk.CTkFont(size=12, weight="bold")).pack(anchor="w", pady=(2, 1))
        self.entry_reg_name = ctk.CTkEntry(container, placeholder_text="Иванов Иван Иванович", height=34)
        self.entry_reg_name.pack(fill="x", pady=(0, 6))

        ctk.CTkLabel(container, text="Логин:", font=ctk.CTkFont(size=12, weight="bold")).pack(anchor="w", pady=(2, 1))
        self.entry_reg_login = ctk.CTkEntry(container, placeholder_text="ivanov_ii", height=34)
        self.entry_reg_login.pack(fill="x", pady=(0, 6))

        ctk.CTkLabel(container, text="Пароль (≥12 симв., спецсимвол, регистры):", font=ctk.CTkFont(size=12, weight="bold")).pack(anchor="w", pady=(2, 1))
        self.entry_reg_pwd = ctk.CTkEntry(container, placeholder_text="Пароль", show="*", height=34)
        self.entry_reg_pwd.pack(fill="x", pady=(0, 6))

        ctk.CTkLabel(container, text="Повторите пароль:", font=ctk.CTkFont(size=12, weight="bold")).pack(anchor="w", pady=(2, 1))
        self.entry_reg_confirm = ctk.CTkEntry(container, placeholder_text="Повторите пароль", show="*", height=34)
        self.entry_reg_confirm.pack(fill="x", pady=(0, 6))

        self.lbl_reg_err = ctk.CTkLabel(
            container,
            text="",
            font=ctk.CTkFont(size=11),
            wraplength=380,
            text_color="#EF4444",
        )
        self.lbl_reg_err.pack(pady=3)

        self.btn_register = ctk.CTkButton(
            container,
            text="Подать заявку на регистрацию",
            height=38,
            fg_color="#10B981",
            hover_color="#059669",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._on_register,
        )
        self.btn_register.pack(fill="x", pady=(6, 5))

    def _on_password_login(self) -> None:
        self.lbl_login_err.configure(text="")
        login = self.entry_login.get().strip()
        pwd = self.entry_password.get()

        if not login or not pwd:
            self.lbl_login_err.configure(text="Введите логин и пароль.")
            return

        try:
            challenge_id, expires_at = AuthService.initiate_login(login, pwd)

            # Открываем модальное окно ожидания 2FA
            TwoFactorDialog(
                parent=self,
                challenge_id=challenge_id,
                expires_at=expires_at,
                on_success=self._on_auth_success,
                on_cancel=lambda: self.lbl_login_err.configure(text="Вход отменен пользователем.", text_color="#EF4444"),
            )
        except AccountLockedError as le:
            self.lbl_login_err.configure(text=f"⛔ {le}", text_color="#EF4444")
        except AuthenticationError as ae:
            self.lbl_login_err.configure(text=f"❌ {ae}", text_color="#EF4444")
        except Exception as e:
            self.lbl_login_err.configure(text=f"Ошибка соединения: {e}", text_color="#EF4444")

    def _on_google_login(self) -> None:
        self.lbl_login_err.configure(text="Запуск браузера для авторизации Google...", text_color="#60A5FA")
        self.update()

        try:
            status, session, message = GoogleAuthService.login_with_google()
            if status == "approved" and session:
                self._on_auth_success(session)
            elif status in ("pending_created", "pending_exists"):
                self.lbl_login_err.configure(text="")
                messagebox.showinfo("Заявка Google OAuth", message)
            else:
                self.lbl_login_err.configure(text=message, text_color="#EF4444")
        except ServiceError as se:
            self.lbl_login_err.configure(text=str(se), text_color="#EF4444")
        except Exception as e:
            self.lbl_login_err.configure(text=f"Ошибка Google OAuth: {e}", text_color="#EF4444")

    def _on_register(self) -> None:
        self.lbl_reg_err.configure(text="")
        name = self.entry_reg_name.get().strip()
        login = self.entry_reg_login.get().strip()
        p1 = self.entry_reg_pwd.get()
        p2 = self.entry_reg_confirm.get()

        if not name or not login or not p1:
            self.lbl_reg_err.configure(text="Все поля обязательны для заполнения.")
            return

        if p1 != p2:
            self.lbl_reg_err.configure(text="Пароли не совпадают.")
            return

        try:
            user_id, link_code = AuthService.register_user(name, login, p1)

            messagebox.showinfo(
                "Заявка зарегистрирована",
                f"✅ Ваша заявка успешно отправлена (статус: pending)!\n\n"
                f"📌 КОД ДЛЯ ПРИВЯЗКИ TELEGRAM:\n"
                f"👉  {link_code}  👈 (действителен 10 минут)\n\n"
                f"Отправьте боту команду:\n/start {link_code}\n\n"
                f"Доступ в систему откроется после подтверждения администратором.",
            )

            # Очистка полей и переключение на вкладку входа
            self.entry_reg_name.delete(0, "end")
            self.entry_reg_login.delete(0, "end")
            self.entry_reg_pwd.delete(0, "end")
            self.entry_reg_confirm.delete(0, "end")
            self.tabs.set("Вход")
            self.entry_login.delete(0, "end")
            self.entry_login.insert(0, login)

        except ServiceError as se:
            self.lbl_reg_err.configure(text=str(se))
        except Exception as e:
            self.lbl_reg_err.configure(text=f"Ошибка регистрации: {e}")

    def _open_recovery_dialog(self) -> None:
        RecoveryDialog(self)

    def _on_auth_success(self, session: UserSession) -> None:
        """Обработчик успешного входа (2FA или Google). Открывает MainWindow."""
        self.withdraw()  # Прячем окно входа

        def handle_logout():
            self.entry_password.delete(0, "end")
            self.lbl_login_err.configure(text="")
            self.deiconify()  # Возвращаем окно входа

        main_win = MainWindow(session=session, on_logout=handle_logout)
        main_win.mainloop()


def run_app() -> None:
    setup_logging()
    install_global_excepthook()
    log_app_event("APP_START", message="Запуск приложения ИС «Аптека»")
    app = AuthWindow()
    app.mainloop()


if __name__ == "__main__":
    run_app()
