"""
Вкладка администратора безопасности:
- Управление учетными записями пользователей (одобрение, отклонение, смена ролей, блокировка, отвязка Telegram);
"""

from __future__ import annotations

import tkinter as tk
from tkinter import messagebox, simpledialog, ttk
import customtkinter as ctk

from app.services import UserSession, ServiceError
from app.services.user_service import UserService


class AdminTab(ctk.CTkFrame):
    def __init__(self, parent: ctk.CTkFrame, session: UserSession):
        super().__init__(parent)
        self.session = session
        self._build_ui()
        self.refresh_users()

    def _build_ui(self) -> None:
        # Панель действий
        act_frame = ctk.CTkFrame(self)
        act_frame.pack(fill="x", padx=10, pady=(10, 5))

        self.btn_refresh = ctk.CTkButton(act_frame, text="🔄 Обновить", width=100, command=self.refresh_users)
        self.btn_refresh.pack(side="left", padx=5, pady=5)

        self.btn_approve = ctk.CTkButton(
            act_frame, text="✅ Одобрить", fg_color="#10B981", hover_color="#059669",
            width=110, command=self._on_approve,
        )
        self.btn_approve.pack(side="left", padx=5, pady=5)

        self.btn_reject = ctk.CTkButton(
            act_frame, text="❌ Отклонить", fg_color="#EF4444", hover_color="#DC2626",
            width=110, command=self._on_reject,
        )
        self.btn_reject.pack(side="left", padx=5, pady=5)

        self.combo_role = ctk.CTkComboBox(act_frame, values=["admin", "pharmacist", "reader"], width=130)
        self.combo_role.set("pharmacist")
        self.combo_role.pack(side="left", padx=5, pady=5)

        self.btn_change_role = ctk.CTkButton(act_frame, text="Назначить роль", width=120, command=self._on_change_role)
        self.btn_change_role.pack(side="left", padx=5, pady=5)

        self.btn_unlink_tg = ctk.CTkButton(act_frame, text="Отвязать TG", fg_color="#F59E0B", hover_color="#D97706", width=110, command=self._on_unlink_tg)
        self.btn_unlink_tg.pack(side="left", padx=5, pady=5)

        self.btn_block = ctk.CTkButton(act_frame, text="Блокировка / Разблок.", width=150, command=self._on_toggle_block)
        self.btn_block.pack(side="left", padx=5, pady=5)

        self.btn_delete = ctk.CTkButton(
            act_frame, text="🗑 Удалить", fg_color="#991B1B", hover_color="#7F1D1D",
            width=100, command=self._on_delete_user,
        )
        self.btn_delete.pack(side="left", padx=5, pady=5)

        # Панель контроля целостности (СЗИ)
        sec_frame = ctk.CTkFrame(self)
        sec_frame.pack(fill="x", padx=10, pady=(0, 5))

        ctk.CTkLabel(
            sec_frame,
            text="🛡 Контроль целостности (SHA-256) и аудит:",
            font=ctk.CTkFont(size=12, weight="bold"),
        ).pack(side="left", padx=10, pady=5)

        ctk.CTkButton(
            sec_frame, text="Проверить целостность", width=165,
            fg_color="#2563EB", hover_color="#1D4ED8", command=self._on_check_integrity,
        ).pack(side="left", padx=5, pady=5)

        ctk.CTkButton(
            sec_frame, text="Обновить эталон SHA-256", width=175,
            fg_color="#4B5563", hover_color="#374151", command=self._on_update_integrity_baseline,
        ).pack(side="left", padx=5, pady=5)

        # Таблица пользователей (ttk.Treeview)
        table_frame = ctk.CTkFrame(self)
        table_frame.pack(fill="both", expand=True, padx=10, pady=5)

        columns = ("id", "name", "login", "role", "status", "telegram", "google", "fails", "locked", "created")
        self.tree_users = ttk.Treeview(table_frame, columns=columns, show="headings", selectmode="browse")

        self.tree_users.heading("id", text="ID")
        self.tree_users.heading("name", text="ФИО")
        self.tree_users.heading("login", text="Логин")
        self.tree_users.heading("role", text="Роль")
        self.tree_users.heading("status", text="Статус")
        self.tree_users.heading("telegram", text="Telegram")
        self.tree_users.heading("google", text="Google Email")
        self.tree_users.heading("fails", text="Ошибок")
        self.tree_users.heading("locked", text="Блокировка до")
        self.tree_users.heading("created", text="Дата создания")

        self.tree_users.column("id", width=40, anchor="center")
        self.tree_users.column("name", width=160)
        self.tree_users.column("login", width=100)
        self.tree_users.column("role", width=90, anchor="center")
        self.tree_users.column("status", width=90, anchor="center")
        self.tree_users.column("telegram", width=80, anchor="center")
        self.tree_users.column("google", width=140)
        self.tree_users.column("fails", width=60, anchor="center")
        self.tree_users.column("locked", width=120)
        self.tree_users.column("created", width=120)

        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree_users.yview)
        self.tree_users.configure(yscrollcommand=scrollbar.set)

        self.tree_users.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

    def _get_selected_user_id(self) -> int | None:
        selected = self.tree_users.selection()
        if not selected:
            messagebox.showwarning("Внимание", "Выберите пользователя в таблице.")
            return None
        item = self.tree_users.item(selected[0])
        return int(item["values"][0])

    def refresh_users(self) -> None:
        for item in self.tree_users.get_children():
            self.tree_users.delete(item)

        try:
            users = UserService.list_users(self.session)
            for u in users:
                tg_status = "✅ Да" if u.get("telegram_chat_id") else "❌ Нет"
                created = str(u.get("created_at"))[:19] if u.get("created_at") else ""
                locked = str(u.get("locked_until"))[:19] if u.get("locked_until") else "—"

                self.tree_users.insert(
                    "",
                    "end",
                    values=(
                        u["user_id"],
                        u["full_name"],
                        u["login"],
                        u["role_name"],
                        u["status"],
                        tg_status,
                        u.get("google_email") or "—",
                        u.get("failed_attempts", 0),
                        locked,
                        created,
                    ),
                )
        except Exception as e:
            messagebox.showerror("Ошибка загрузки", f"Не удалось загрузить список пользователей:\n{e}")

    def _on_approve(self) -> None:
        uid = self._get_selected_user_id()
        if not uid:
            return
        role = self.combo_role.get()
        try:
            UserService.approve_user(self.session, uid, target_role_name=role)
            messagebox.showinfo("Успех", f"Пользователь ID {uid} успешно одобрен с ролью «{role}».")
            self.refresh_users()
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))

    def _on_reject(self) -> None:
        uid = self._get_selected_user_id()
        if not uid:
            return
        if not messagebox.askyesno("Подтверждение", f"Отклонить заявку пользователя ID {uid}?"):
            return
        try:
            UserService.reject_user(self.session, uid)
            messagebox.showinfo("Успех", f"Заявка пользователя ID {uid} отклонена.")
            self.refresh_users()
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))

    def _on_change_role(self) -> None:
        uid = self._get_selected_user_id()
        if not uid:
            return
        role = self.combo_role.get()
        if role == "admin":
            pwd = self._ask_admin_password_pam("Назначение привилегированной роли «admin»")
            if pwd is None:
                return
            try:
                UserService.verify_admin_password(self.session, pwd)
            except Exception as e:
                messagebox.showerror("Отказ PAM", str(e))
                return
        try:
            UserService.change_user_role(self.session, uid, new_role_name=role)
            messagebox.showinfo("Успех", f"Роль пользователя ID {uid} изменена на «{role}».")
            self.refresh_users()
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))

    def _on_unlink_tg(self) -> None:
        uid = self._get_selected_user_id()
        if not uid:
            return
        if not messagebox.askyesno("Подтверждение", f"Отвязать Telegram от пользователя ID {uid}?"):
            return
        try:
            UserService.unlink_telegram(self.session, uid)
            messagebox.showinfo("Успех", f"Telegram пользователя ID {uid} отвязан.")
            self.refresh_users()
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))

    def _on_toggle_block(self) -> None:
        uid = self._get_selected_user_id()
        if not uid:
            return

        selected = self.tree_users.selection()[0]
        cur_status = self.tree_users.item(selected)["values"][4]
        is_blocked = (cur_status == "blocked")
        new_state = not is_blocked

        action_name = "разблокировать" if is_blocked else "заблокировать"
        if not messagebox.askyesno("Подтверждение", f"Вы уверены, что хотите {action_name} пользователя ID {uid}?"):
            return

        try:
            UserService.set_user_blocked(self.session, uid, blocked=new_state)
            messagebox.showinfo("Успех", f"Статус пользователя обновлен.")
            self.refresh_users()
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))

    def _ask_admin_password_pam(self, action_title: str) -> str | None:
        """PAM-диалог повторного подтверждения пароля администратора."""
        return simpledialog.askstring(
            title="Подтверждение PAM",
            prompt=f"{action_title}.\nВведите текущий пароль администратора:",
            parent=self.winfo_toplevel(),
            show="•",
        )

    def _on_delete_user(self) -> None:
        uid = self._get_selected_user_id()
        if not uid:
            return
        selected = self.tree_users.selection()[0]
        login = self.tree_users.item(selected)["values"][2]

        if not messagebox.askyesno(
            "Подтверждение удаления",
            f"Вы действительно хотите БЕЗВОЗВРАТНО удалить пользователя «{login}» (ID={uid})?",
        ):
            return

        pwd = self._ask_admin_password_pam(f"Удаление пользователя «{login}»")
        if pwd is None:
            return

        try:
            deleted_login = UserService.delete_user(self.session, uid, admin_password=pwd)
            messagebox.showinfo("Успех", f"Пользователь «{deleted_login}» успешно удален.")
            self.refresh_users()
        except Exception as e:
            messagebox.showerror("Ошибка удаления", str(e))

    def _on_check_integrity(self) -> None:
        try:
            from app.security.integrity import verify_integrity
            ok, rep = verify_integrity(self.session)
            seq = rep.get("event_log_sequence", {})
            msg = (
                f"Проверено файлов (SHA-256): {rep.get('checked_files')}\n"
                f"Изменено: {len(rep.get('modified', []))}\n"
                f"Отсутствует: {len(rep.get('missing', []))}\n"
                f"Новых (не в эталоне): {len(rep.get('added', []))}\n"
                + ("Проверка нумерации EventLog недоступна." if "error_type" in seq else
                   f"Пропусков в нумерации EventLog: {seq.get('gaps', 0)}")
            )
            if ok:
                messagebox.showinfo("Контроль целостности: НОРМА", f"✅ Нарушений целостности не обнаружено.\n\n{msg}")
            else:
                details = ""
                if rep.get("modified"):
                    details += "\nИзмененные файлы:\n• " + "\n• ".join(rep["modified"][:10])
                if rep.get("missing"):
                    details += "\nОтсутствующие файлы:\n• " + "\n• ".join(rep["missing"][:10])
                messagebox.showwarning("НАРУШЕНИЕ ЦЕЛОСТНОСТИ!", f"⚠️ Обнаружены отклонения!\n\n{msg}{details}")
        except Exception as e:
            messagebox.showerror("Ошибка проверки", str(e))

    def _on_update_integrity_baseline(self) -> None:
        pwd = self._ask_admin_password_pam("Обновление эталонного манифеста SHA-256")
        if pwd is None:
            return
        try:
            UserService.verify_admin_password(self.session, pwd)
            from app.security.integrity import update_integrity_manifest
            cnt = update_integrity_manifest(self.session)
            messagebox.showinfo("Успех", f"✅ Эталон целостности SHA-256 обновлен ({cnt} файлов).")
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
