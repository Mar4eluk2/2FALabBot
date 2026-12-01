"""
Вкладка читателя (роль 'reader'):
- Отображает только несекретный реестр учетных записей из представления v_user_accounts;
- Исключает доступ к хешам паролей, токенам, привязкам Telegram/Google и журналу аудита.
"""

from __future__ import annotations

from tkinter import ttk, messagebox
import customtkinter as ctk

from app.services import UserSession
from app.services.user_service import UserService


class ReaderTab(ctk.CTkFrame):
    def __init__(self, parent: ctk.CTkFrame, session: UserSession):
        super().__init__(parent)
        self.session = session
        self._build_ui()
        self.refresh_users()

    def _build_ui(self) -> None:
        top_bar = ctk.CTkFrame(self)
        top_bar.pack(fill="x", padx=10, pady=(10, 5))

        btn_ref = ctk.CTkButton(top_bar, text="🔄 Обновить реестр", width=140, command=self.refresh_users)
        btn_ref.pack(side="left", padx=5, pady=5)

        lbl_notice = ctk.CTkLabel(
            top_bar,
            text="🔒 Режим ограниченного доступа (Reader). Данные запрашиваются из представления v_user_accounts.",
            font=ctk.CTkFont(size=12, slant="italic"),
            text_color="#9CA3AF",
        )
        lbl_notice.pack(side="left", padx=15, pady=5)

        table_frame = ctk.CTkFrame(self)
        table_frame.pack(fill="both", expand=True, padx=10, pady=5)

        cols = ("id", "name", "login", "role", "status", "created")
        self.tree_users = ttk.Treeview(table_frame, columns=cols, show="headings", selectmode="browse")

        self.tree_users.heading("id", text="ID")
        self.tree_users.heading("name", text="ФИО")
        self.tree_users.heading("login", text="Логин")
        self.tree_users.heading("role", text="Роль")
        self.tree_users.heading("status", text="Статус")
        self.tree_users.heading("created", text="Дата регистрации")

        self.tree_users.column("id", width=50, anchor="center")
        self.tree_users.column("name", width=220)
        self.tree_users.column("login", width=140)
        self.tree_users.column("role", width=120, anchor="center")
        self.tree_users.column("status", width=120, anchor="center")
        self.tree_users.column("created", width=180)

        scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree_users.yview)
        self.tree_users.configure(yscrollcommand=scroll.set)

        self.tree_users.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

    def refresh_users(self) -> None:
        for it in self.tree_users.get_children():
            self.tree_users.delete(it)

        try:
            # Запрос выполняется сервисным слоем строго к представлению v_user_accounts
            users = UserService.list_users(self.session)
            for u in users:
                c_str = str(u.get("created_at"))[:19] if u.get("created_at") else ""
                self.tree_users.insert(
                    "", "end",
                    values=(
                        u["user_id"],
                        u["full_name"],
                        u["login"],
                        u["role_name"],
                        u["status"],
                        c_str,
                    ),
                )
        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось загрузить реестр:\n{e}")
