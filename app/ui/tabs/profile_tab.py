"""
Вкладка профиля пользователя:
- Просмотр информации об аккаунте;
- Привязка/отвязка Google-аккаунта (OAuth 2.0);
- Просмотр статуса привязки Telegram и получение одноразового кода для /start;
- Смена текущего пароля с проверкой политики сложности.
"""

from __future__ import annotations

from tkinter import messagebox
import customtkinter as ctk

from app.services import UserSession, ServiceError
from app.services.auth_service import AuthService
from app.services.oauth_service import GoogleAuthService
from app.security.hashing import verify_password, hash_password
from app.security.passwords import validate_password
from app.db.connection import get_cursor
from app.db.audit import AuditLogger


class ProfileTab(ctk.CTkFrame):
    def __init__(self, parent: ctk.CTkFrame, session: UserSession):
        super().__init__(parent)
        self.session = session
        self._build_ui()

    def _build_ui(self) -> None:
        scroll = ctk.CTkScrollableFrame(self)
        scroll.pack(fill="both", expand=True, padx=15, pady=15)

        # 1. Блок учетной записи
        f_info = ctk.CTkFrame(scroll)
        f_info.pack(fill="x", padx=10, pady=10)

        ctk.CTkLabel(f_info, text="👤 Данные учетной записи", font=ctk.CTkFont(size=15, weight="bold")).pack(anchor="w", padx=15, pady=(10, 5))
        ctk.CTkLabel(f_info, text=f"ФИО: {self.session.full_name}").pack(anchor="w", padx=20, pady=2)
        ctk.CTkLabel(f_info, text=f"Логин: {self.session.login}").pack(anchor="w", padx=20, pady=2)
        ctk.CTkLabel(f_info, text=f"Роль в системе: {self.session.role_name}").pack(anchor="w", padx=20, pady=2)
        ctk.CTkLabel(f_info, text=f"Статус: {self.session.status}").pack(anchor="w", padx=20, pady=(2, 10))

        # 2. Блок Telegram 2FA
        f_tg = ctk.CTkFrame(scroll)
        f_tg.pack(fill="x", padx=10, pady=10)

        ctk.CTkLabel(f_tg, text="📱 Двухфакторная аутентификация (Telegram)", font=ctk.CTkFont(size=15, weight="bold")).pack(anchor="w", padx=15, pady=(10, 5))

        tg_status = "✅ Привязан к боту" if self.session.telegram_chat_id else "❌ Не привязан (вход по паролю будет заблокирован)"
        self.lbl_tg_status = ctk.CTkLabel(f_tg, text=f"Статус: {tg_status}")
        self.lbl_tg_status.pack(anchor="w", padx=20, pady=2)

        self.btn_gen_tg_code = ctk.CTkButton(
            f_tg,
            text="Получить код привязки Telegram",
            command=self._on_get_tg_link_code,
        )
        self.btn_gen_tg_code.pack(anchor="w", padx=20, pady=8)

        self.lbl_tg_code_display = ctk.CTkLabel(
            f_tg,
            text="",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#60A5FA",
        )
        self.lbl_tg_code_display.pack(anchor="w", padx=20, pady=(0, 10))

        # 3. Блок Google OAuth 2.0
        f_google = ctk.CTkFrame(scroll)
        f_google.pack(fill="x", padx=10, pady=10)

        ctk.CTkLabel(f_google, text="🌐 Вход через Google OAuth 2.0", font=ctk.CTkFont(size=15, weight="bold")).pack(anchor="w", padx=15, pady=(10, 5))

        g_text = f"✅ Привязан: {self.session.google_email} (вход без Telegram 2FA)" if self.session.google_email else "❌ Google-аккаунт не привязан"
        self.lbl_google_status = ctk.CTkLabel(f_google, text=f"Статус: {g_text}")
        self.lbl_google_status.pack(anchor="w", padx=20, pady=2)

        btn_box = ctk.CTkFrame(f_google, fg_color="transparent")
        btn_box.pack(anchor="w", padx=20, pady=8)

        self.btn_link_google = ctk.CTkButton(
            btn_box,
            text="Привязать Google-аккаунт",
            fg_color="#3B82F6",
            hover_color="#2563EB",
            command=self._on_link_google,
        )
        self.btn_link_google.pack(side="left", padx=(0, 10))

        if self.session.google_email:
            self.btn_unlink_google = ctk.CTkButton(
                btn_box,
                text="Отвязать Google",
                fg_color="#EF4444",
                hover_color="#DC2626",
                command=self._on_unlink_google,
            )
            self.btn_unlink_google.pack(side="left")

        # 4. Блок смены пароля
        f_pwd = ctk.CTkFrame(scroll)
        f_pwd.pack(fill="x", padx=10, pady=10)

        ctk.CTkLabel(f_pwd, text="🔑 Смена пароля", font=ctk.CTkFont(size=15, weight="bold")).pack(anchor="w", padx=15, pady=(10, 5))

        self.entry_old_pwd = ctk.CTkEntry(f_pwd, placeholder_text="Текущий пароль", show="*", width=320)
        self.entry_old_pwd.pack(anchor="w", padx=20, pady=4)

        self.entry_new_pwd = ctk.CTkEntry(f_pwd, placeholder_text="Новый пароль (≥12 симв., спецсимвол)", show="*", width=320)
        self.entry_new_pwd.pack(anchor="w", padx=20, pady=4)

        self.entry_confirm_new_pwd = ctk.CTkEntry(f_pwd, placeholder_text="Повторите новый пароль", show="*", width=320)
        self.entry_confirm_new_pwd.pack(anchor="w", padx=20, pady=4)

        btn_change_pwd = ctk.CTkButton(f_pwd, text="Обновить пароль", command=self._on_change_password)
        btn_change_pwd.pack(anchor="w", padx=20, pady=(8, 12))

    def _on_get_tg_link_code(self) -> None:
        try:
            code = AuthService.get_or_create_link_code(self.session.user_id)
            self.lbl_tg_code_display.configure(
                text=f"Код привязки: {code} (TTL 10 мин)\nОтправьте боту команду: /start {code}"
            )
        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось сгенерировать код: {e}")

    def _on_link_google(self) -> None:
        try:
            email = GoogleAuthService.link_google_to_current_user(self.session.user_id)
            self.session.google_email = email
            self.lbl_google_status.configure(text=f"Статус: ✅ Привязан: {email} (вход без Telegram 2FA)")
            messagebox.showinfo("Успех", f"Google-аккаунт «{email}» успешно привязан!")
        except Exception as e:
            messagebox.showerror("Ошибка Google OAuth", str(e))

    def _on_unlink_google(self) -> None:
        if not messagebox.askyesno("Подтверждение", "Отвязать аккаунт Google?"):
            return
        try:
            GoogleAuthService.unlink_google_account(self.session.user_id)
            self.session.google_email = None
            self.lbl_google_status.configure(text="Статус: ❌ Google-аккаунт не привязан")
            messagebox.showinfo("Успех", "Google-аккаунт отвязан.")
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))

    def _on_change_password(self) -> None:
        old_pwd = self.entry_old_pwd.get()
        new_pwd = self.entry_new_pwd.get()
        conf_pwd = self.entry_confirm_new_pwd.get()

        if not old_pwd or not new_pwd:
            messagebox.showwarning("Внимание", "Заполните старый и новый пароли.")
            return

        if new_pwd != conf_pwd:
            messagebox.showerror("Ошибка", "Новые пароли не совпадают.")
            return

        is_valid, errors = validate_password(new_pwd, login=self.session.login)
        if not is_valid:
            messagebox.showerror("Ошибка сложности пароля", "\n".join(errors))
            return

        # Проверка текущего пароля
        with get_cursor() as cursor:
            cursor.execute("SELECT password_hash FROM dbo.Users WHERE user_id = ?", (self.session.user_id,))
            row = cursor.fetchone()
            if not row or not verify_password(row[0], old_pwd):
                messagebox.showerror("Ошибка", "Неверно введен текущий пароль.")
                return

            new_hash = hash_password(new_pwd)
            cursor.execute("UPDATE dbo.Users SET password_hash = ?, updated_at = SYSUTCDATETIME() WHERE user_id = ?", (new_hash, self.session.user_id))

        AuditLogger.log("PASSWORD_CHANGED_BY_USER", "SUCCESS", "Пароль изменен пользователем в профиле", user_id=self.session.user_id, user_login=self.session.login)
        messagebox.showinfo("Успех", "Пароль успешно обновлен!")
        self.entry_old_pwd.delete(0, "end")
        self.entry_new_pwd.delete(0, "end")
        self.entry_confirm_new_pwd.delete(0, "end")
