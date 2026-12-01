"""
Главное окно приложения ИС «Аптека».
Динамически отображает рабочие вкладки в зависимости от роли аутентифицированного пользователя (RBAC).
Журналирует открытие разделов (SECTION_OPENED).
"""

from __future__ import annotations

from typing import Callable
import customtkinter as ctk

from app.logging_ import log_auth_event
from app.services import UserSession
from app.services.event_log_service import log_event
from app.ui.tabs.admin_tab import AdminTab
from app.ui.tabs.pharmacist_tab import PharmacistTab
from app.ui.tabs.reader_tab import ReaderTab
from app.ui.tabs.profile_tab import ProfileTab
from app.ui.tabs.event_log_tab import EventLogTab
from app.ui.tabs.backup_tab import BackupTab


class MainWindow(ctk.CTk):
    def __init__(self, session: UserSession, on_logout: Callable[[], None]):
        super().__init__()
        self.session = session
        self.on_logout = on_logout

        self.title(f"ИС «Аптека» — [{session.role_name.upper()}] {session.full_name}")
        self.geometry("1180x760")
        self.minsize(1000, 650)

        self._build_header()
        self._build_tabs()

        # PAM: автоматическое завершение сессии при длительном бездействии
        # 5 минут для привилегированной роли admin, 15 минут для остальных ролей
        self._idle_timeout_ms = 300_000 if self.session.role_name == "admin" else 900_000
        self._idle_after_id: str | None = None
        self._setup_inactivity_monitor()

        log_event(
            category="USER_ACTION",
            event_code="SECTION_OPENED",
            level="INFO",
            result="SUCCESS",
            user=self.session,
            message=f"Пользователь вошел в главное окно системы (роль: {self.session.role_name})",
            details={"role": self.session.role_name, "section": "main_window"},
        )

    def _setup_inactivity_monitor(self) -> None:
        """Отслеживает активность пользователя для автоматического завершения сессии (PAM)."""
        for ev in ("<Motion>", "<KeyPress>", "<ButtonPress>"):
            self.bind_all(ev, self._reset_inactivity_timer, add="+")
        self._reset_inactivity_timer()

    def _reset_inactivity_timer(self, _event=None) -> None:
        if self._idle_after_id is not None:
            try:
                self.after_cancel(self._idle_after_id)
            except Exception:
                pass
        try:
            if self.winfo_exists():
                self._idle_after_id = self.after(self._idle_timeout_ms, self._on_inactivity_timeout)
        except Exception:
            pass

    def _on_inactivity_timeout(self) -> None:
        """Принудительно завершает сессию при простое (PAM)."""
        self._idle_after_id = None
        log_auth_event(
            "SESSION_TIMEOUT",
            user=self.session.login,
            message=f"Сессия завершена автоматически по таймауту неактивности ({self._idle_timeout_ms // 60000} мин)",
            level=30,
            result="SUCCESS",
        )
        try:
            from tkinter import messagebox
            messagebox.showwarning(
                "Таймаут безопасности (PAM)",
                "Сессия автоматически завершена из-за длительного бездействия.\nВыполните повторный вход.",
            )
        except Exception:
            pass
        self._logout()

    def _build_header(self) -> None:
        header = ctk.CTkFrame(self, height=60, corner_radius=0, fg_color="#1F2937")
        header.pack(fill="x", side="top")

        lbl_app = ctk.CTkLabel(
            header,
            text="💊 ИС «Аптека»",
            font=ctk.CTkFont(size=20, weight="bold"),
            text_color="#F9FAFB",
        )
        lbl_app.pack(side="left", padx=20, pady=12)

        # Ролевой бейдж
        role_colors = {
            "admin": "#EF4444",       # Красный
            "pharmacist": "#10B981",  # Зеленый
            "reader": "#6B7280",      # Серый
        }
        role_badge = ctk.CTkLabel(
            header,
            text=f"  {self.session.role_name.upper()}  ",
            fg_color=role_colors.get(self.session.role_name, "#4B5563"),
            corner_radius=6,
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#FFFFFF",
        )
        role_badge.pack(side="left", padx=10, pady=12)

        # Кнопка выхода
        btn_logout = ctk.CTkButton(
            header,
            text="Выйти из системы",
            width=130,
            fg_color="#374151",
            hover_color="#4B5563",
            command=self._logout,
        )
        btn_logout.pack(side="right", padx=20, pady=12)

        # Информация о пользователе
        lbl_user = ctk.CTkLabel(
            header,
            text=f"Вы вошли как: {self.session.full_name} ({self.session.login})",
            font=ctk.CTkFont(size=13),
            text_color="#D1D5DB",
        )
        lbl_user.pack(side="right", padx=15, pady=12)

    def _build_tabs(self) -> None:
        self.tabview = ctk.CTkTabview(self, corner_radius=8, command=self._on_tab_change)
        self.tabview.pack(fill="both", expand=True, padx=15, pady=15)

        role = self.session.role_name

        if role == "admin":
            tab_admin = self.tabview.add("Управление пользователями")
            AdminTab(tab_admin, self.session).pack(fill="both", expand=True)

            tab_audit = self.tabview.add("Журнал событий")
            EventLogTab(tab_audit, self.session).pack(fill="both", expand=True)

            tab_backup = self.tabview.add("Резервные копии")
            BackupTab(tab_backup, self.session, on_logout=self._logout).pack(fill="both", expand=True)

        elif role == "pharmacist":
            tab_pharm = self.tabview.add("Аптека и склад")
            PharmacistTab(tab_pharm, self.session).pack(fill="both", expand=True)

        elif role == "reader":
            tab_reader = self.tabview.add("Реестр аккаунтов")
            ReaderTab(tab_reader, self.session).pack(fill="both", expand=True)

        # Вкладка профиля доступна всем ролям
        tab_profile = self.tabview.add("Мой профиль")
        ProfileTab(tab_profile, self.session).pack(fill="both", expand=True)

    def _on_tab_change(self) -> None:
        """Логирует переключение разделов интерфейса."""
        active_tab = self.tabview.get()
        log_event(
            category="USER_ACTION",
            event_code="SECTION_OPENED",
            level="INFO",
            result="SUCCESS",
            user=self.session,
            message=f"Переключение на вкладку «{active_tab}»",
            details={"section": active_tab},
        )

    def _logout(self) -> None:
        if getattr(self, "_idle_after_id", None) is not None:
            try:
                self.after_cancel(self._idle_after_id)
            except Exception:
                pass
            self._idle_after_id = None
        log_auth_event("LOGOUT", user=self.session.login, message="Пользователь выполнил выход из системы")
        self.destroy()
        self.on_logout()
