"""
Вкладка управления резервным копированием и восстановлением базы данных.
Доступна исключительно роли 'admin'.
Реализует:
- Создание резервных копий (BACKUP WITH CHECKSUM);
- Проверку целостности копий (RESTORE VERIFYONLY);
- Восстановление базы данных с модальным подтверждением (пароль + имя БД);
- Асинхронное выполнение длительных процедур в отдельном потоке с индикацией;
- Принудительный логаут после завершения восстановления.
"""

from __future__ import annotations

import datetime
from pathlib import Path
import threading
from tkinter import ttk, messagebox, filedialog, simpledialog
import tkinter as tk
import customtkinter as ctk

from app.services import UserSession
from app.services.backup_service import BackupService
from app.services.backup_schedule import configure_event_retention, configure_schedule, read_event_retention, read_schedule
from app.services.event_backup import EventBackupService, MAX_RETENTION_DAYS
from app.services.user_service import UserService
from app.ui.formatting import utc_to_local_str


class RestoreConfirmDialog(ctk.CTkToplevel):
    """Модальный диалог подтверждения восстановления БД."""
    def __init__(self, parent: tk.Widget, expected_db_name: str, on_confirmed):
        super().__init__(parent)
        self.expected_db_name = expected_db_name
        self.on_confirmed = on_confirmed

        self.title("Подтверждение восстановления базы данных")
        self.geometry("450x320")
        self.resizable(False, False)

        self.transient(parent)
        self.grab_set()

        lbl_warn = ctk.CTkLabel(
            self,
            text="⚠️ ВНИМАНИЕ: ОПЕРАЦИЯ ВОССТАНОВЛЕНИЯ!\n"
                 "Текущие данные базы будут заменены состоянием из архивной копии.\n"
                 "Перед процедурой будет создана страховочная копия, а журнал аудита\n"
                 "будет автоматически сохранён и объединён без потери записей.",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#EF4444",
            justify="center",
        )
        lbl_warn.pack(padx=20, pady=(15, 10))

        form_frame = ctk.CTkFrame(self, fg_color="transparent")
        form_frame.pack(fill="x", padx=25, pady=10)

        ctk.CTkLabel(form_frame, text="Введите текущий пароль администратора:").pack(anchor="w", pady=(5, 2))
        self.entry_pwd = ctk.CTkEntry(form_frame, show="•", width=380)
        self.entry_pwd.pack(fill="x", pady=(0, 10))

        ctk.CTkLabel(
            form_frame,
            text=f"Для подтверждения введите имя базы данных ({expected_db_name}):",
        ).pack(anchor="w", pady=(5, 2))
        self.entry_dbname = ctk.CTkEntry(form_frame, width=380, placeholder_text=expected_db_name)
        self.entry_dbname.pack(fill="x", pady=(0, 10))

        btn_frame = ctk.CTkFrame(self, fg_color="transparent")
        btn_frame.pack(fill="x", padx=25, pady=10)

        btn_ok = ctk.CTkButton(
            btn_frame,
            text="Начать восстановление",
            fg_color="#EF4444",
            hover_color="#DC2626",
            width=180,
            command=self._on_submit,
        )
        btn_ok.pack(side="right", padx=5)

        btn_cancel = ctk.CTkButton(
            btn_frame,
            text="Отмена",
            fg_color="#4B5563",
            hover_color="#374151",
            width=100,
            command=self.destroy,
        )
        btn_cancel.pack(side="right", padx=5)

    def _on_submit(self):
        pwd = self.entry_pwd.get()
        dbname = self.entry_dbname.get().strip()

        if not pwd:
            messagebox.showwarning("Внимание", "Введите пароль администратора.")
            return

        if dbname != self.expected_db_name:
            messagebox.showerror(
                "Ошибка",
                f"Имя базы данных должно в точности совпадать с «{self.expected_db_name}».",
            )
            return

        self.destroy()
        self.on_confirmed(pwd, dbname)


class BackupTab(ctk.CTkFrame):
    def __init__(self, parent: ctk.CTkFrame, session: UserSession, on_logout):
        super().__init__(parent)
        self.session = session
        self.on_logout = on_logout
        self._is_busy = False

        self._build_ui()
        self.refresh_history()

    def _build_ui(self) -> None:
        # Верхняя панель действий
        act_frame = ctk.CTkFrame(self)
        act_frame.pack(fill="x", padx=10, pady=(10, 5))

        self.btn_create = ctk.CTkButton(
            act_frame,
            text="💾 Создать резервную копию",
            fg_color="#10B981",
            hover_color="#059669",
            width=180,
            command=self._on_create_backup_click,
        )
        self.btn_create.pack(side="left", padx=5, pady=8)

        self.btn_verify = ctk.CTkButton(
            act_frame,
            text="🔍 Проверить копию (VERIFY)",
            width=170,
            command=self._on_verify_backup_click,
        )
        self.btn_verify.pack(side="left", padx=5, pady=8)

        self.btn_restore = ctk.CTkButton(
            act_frame,
            text="🔄 Восстановить из копии...",
            fg_color="#EF4444",
            hover_color="#DC2626",
            width=180,
            command=self._on_restore_click,
        )
        self.btn_restore.pack(side="left", padx=5, pady=8)

        self.btn_refresh = ctk.CTkButton(
            act_frame,
            text="🔄 Обновить историю",
            fg_color="#4B5563",
            hover_color="#374151",
            width=130,
            command=self.refresh_history,
        )
        self.btn_refresh.pack(side="left", padx=5, pady=8)

        extra = ctk.CTkFrame(self)
        extra.pack(fill="x", padx=10, pady=5)
        self.btn_event_backup = ctk.CTkButton(extra, text="Копия журнала событий", command=self._on_event_backup)
        self.btn_event_backup.pack(side="left", padx=5, pady=8)
        self.btn_event_restore = ctk.CTkButton(extra, text="Восстановить журнал…", command=self._on_event_restore)
        self.btn_event_restore.pack(side="left", padx=5, pady=8)
        self.btn_schedule = ctk.CTkButton(extra, text="Расписание автобэкапов…", command=self._on_schedule)
        self.btn_schedule.pack(side="left", padx=5, pady=8)
        self.btn_retention = ctk.CTkButton(extra, text="Срок хранения журнала…", command=self._on_event_retention)
        self.btn_retention.pack(side="left", padx=5, pady=8)

        # Индикатор выполнения длительных задач
        self.progress_bar = ctk.CTkProgressBar(self, mode="indeterminate", height=6)
        self.lbl_status = ctk.CTkLabel(
            self,
            text="Готов к работе.",
            font=ctk.CTkFont(size=12, slant="italic"),
            text_color="#9CA3AF",
        )
        self.lbl_status.pack(fill="x", padx=15, pady=(2, 4))

        # Таблица истории резервных копий
        table_frame = ctk.CTkFrame(self)
        table_frame.pack(fill="both", expand=True, padx=10, pady=5)

        cols = ("id", "time", "type", "file", "size", "creator", "status", "verified")
        self.tree = ttk.Treeview(table_frame, columns=cols, show="headings", selectmode="browse")

        self.tree.heading("id", text="#")
        self.tree.heading("time", text="Дата и время (Местное)")
        self.tree.heading("type", text="Тип")
        self.tree.heading("file", text="Имя файла копии")
        self.tree.heading("size", text="Размер")
        self.tree.heading("creator", text="Кто создал")
        self.tree.heading("status", text="Статус")
        self.tree.heading("verified", text="Проверен")

        self.tree.column("id", width=40, anchor="center")
        self.tree.column("time", width=150)
        self.tree.column("type", width=110, anchor="center")
        self.tree.column("file", width=280)
        self.tree.column("size", width=100, anchor="center")
        self.tree.column("creator", width=110, anchor="center")
        self.tree.column("status", width=90, anchor="center")
        self.tree.column("verified", width=90, anchor="center")

        v_scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=v_scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        v_scroll.pack(side="right", fill="y")

    def _set_busy(self, busy: bool, message: str = "") -> None:
        """Переключает статус занятости и блокирует/разблокирует кнопки."""
        self._is_busy = busy
        state = "disabled" if busy else "normal"
        self.btn_create.configure(state=state)
        self.btn_verify.configure(state=state)
        self.btn_restore.configure(state=state)
        self.btn_refresh.configure(state=state)
        self.btn_event_backup.configure(state=state)
        self.btn_event_restore.configure(state=state)
        self.btn_schedule.configure(state=state)
        self.btn_retention.configure(state=state)

        if busy:
            self.progress_bar.pack(fill="x", padx=15, pady=(0, 2))
            self.progress_bar.start()
            self.lbl_status.configure(text=message, text_color="#F59E0B")
        else:
            self.progress_bar.stop()
            self.progress_bar.pack_forget()
            self.lbl_status.configure(text=message or "Готов к работе.", text_color="#9CA3AF")

    def refresh_history(self) -> None:
        """Загружает записи BackupHistory из базы данных."""
        self._history_paths = {}
        for item in self.tree.get_children():
            self.tree.delete(item)

        try:
            records = BackupService.list_backups(self.session)
            for r in records:
                self._history_paths[r["backup_id"]] = r["file_path"]
                loc_time = utc_to_local_str(r.get("backup_time"))
                sz_bytes = r.get("file_size_bytes")
                if sz_bytes:
                    sz_str = f"{sz_bytes / (1024 * 1024):.2f} МБ"
                else:
                    sz_str = "—"

                is_ver = "✅ Да" if r.get("checksum_verified") else "❌ Нет"

                self.tree.insert(
                    "",
                    "end",
                    values=(
                        r["backup_id"],
                        loc_time,
                        r.get("backup_type") or "MANUAL",
                        r.get("file_name") or "",
                        sz_str,
                        r.get("creator_login") or "—",
                        r.get("status") or "UNKNOWN",
                        is_ver,
                    ),
                )
        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось загрузить историю бэкапов:\n{e}")

    def _run_archive_action(self, title, action, complete):
        def task():
            try:
                result = action()
                self.after(0, self._archive_complete, complete, result)
            except Exception as error:
                self.after(0, self._on_operation_error, title, error)

        self._set_busy(True, title)
        threading.Thread(target=task, daemon=False).start()

    def _archive_complete(self, complete, result):
        self._set_busy(False)
        messagebox.showinfo("Готово", complete(result), parent=self.winfo_toplevel())

    def _on_event_backup(self):
        self._run_archive_action("Создание зашифрованной копии журнала…",
                                 lambda: EventBackupService.create(self.session),
                                 lambda path: f"Копия журнала создана.\n{path}")

    def _on_event_restore(self):
        parent = self.winfo_toplevel()
        path = filedialog.askopenfilename(parent=parent, title="Выберите зашифрованную копию журнала",
                                          filetypes=[("Копии журнала", "*.phbevents")],
                                          initialdir=str(BackupService._get_backup_directory()))
        if not path:
            return
        password = simpledialog.askstring("Восстановление журнала", "Введите текущий пароль администратора.",
                                          parent=parent, show="•")
        if password is not None:
            self._run_archive_action("Объединение журнала с копией…",
                                     lambda: EventBackupService.restore(self.session, path, password),
                                     lambda count: f"Добавлено событий из копии: {count}.")

    def _on_event_retention(self):
        parent = self.winfo_toplevel()
        try:
            current = read_event_retention()
        except Exception:
            messagebox.showerror("Срок хранения журнала", "Не удалось прочитать настройки хранения.", parent=parent)
            return
        days = simpledialog.askinteger(
            "Срок хранения журнала",
            "Сколько суток хранить события в БД?\n"
            "Более старые записи перемещаются в зашифрованные архивы.\n"
            "0 отключает автоматическое архивирование.",
            parent=parent, initialvalue=current, minvalue=0, maxvalue=MAX_RETENTION_DAYS,
        )
        if days is None or days == current:
            return
        password = simpledialog.askstring("Подтверждение", "Введите текущий пароль администратора.",
                                          parent=parent, show="•")
        if password is None:
            return

        def save():
            UserService.verify_admin_password(self.session, password)
            configure_event_retention(self.session, days)

        self._run_archive_action("Сохранение срока хранения журнала…", save,
                                 lambda _: "Срок хранения журнала сохранён.")

    def _on_schedule(self):
        parent = self.winfo_toplevel()
        try:
            current = read_schedule()
        except Exception as error:
            messagebox.showerror("Ошибка", str(error), parent=parent)
            return
        dialog = ctk.CTkToplevel(parent)
        dialog.title("Расписание резервного копирования")
        dialog.transient(parent)
        dialog.resizable(False, False)
        mode = ctk.StringVar(value="both" if "both" in current else "separate" if current else "off")
        for label, value in (("Выключено", "off"), ("БД и приложение вместе", "both"), ("Раздельно", "separate")):
            ctk.CTkRadioButton(dialog, text=label, variable=mode, value=value).pack(anchor="w", padx=20, pady=5)
        fields = {}
        for key, label in (("both", "Вместе, часов"), ("database", "База данных, часов"),
                           ("application", "Приложение, часов")):
            row = ctk.CTkFrame(dialog, fg_color="transparent")
            row.pack(fill="x", padx=20, pady=4)
            ctk.CTkLabel(row, text=label).pack(side="left", padx=(0, 15))
            fields[key] = ctk.CTkEntry(row, width=85)
            fields[key].insert(0, str(current.get(key, {}).get("hours", 0)))
            fields[key].pack(side="right")
        ctk.CTkLabel(dialog, text="0 отключает отдельную копию.\nФоновая задача работает при входе в Windows.",
                     justify="left").pack(anchor="w", padx=20, pady=8)

        def save():
            try:
                keys = {"off": (), "separate": ("database", "application"), "both": ("both",)}[mode.get()]
                intervals = {key: int(fields[key].get()) for key in keys}
                if mode.get() == "both" and intervals["both"] < 1:
                    raise ValueError("Для совместной копии укажите интервал от 1 часа.")
            except ValueError as error:
                messagebox.showerror("Интервал", str(error), parent=dialog)
                return
            password = simpledialog.askstring("Подтверждение", "Введите текущий пароль администратора.",
                                              parent=dialog, show="•")
            if password is None:
                return
            dialog.destroy()

            def configure():
                UserService.verify_admin_password(self.session, password)
                configure_schedule(self.session, {key: value for key, value in intervals.items() if value != 0})

            self._run_archive_action("Сохранение расписания…", configure, lambda _: "Расписание сохранено.")

        ctk.CTkButton(dialog, text="Сохранить", command=save).pack(anchor="e", padx=20, pady=10)
        dialog.wait_visibility()
        dialog.grab_set()

    def _get_selected_backup_file(self) -> str | None:
        """Возвращает путь к выбранному файлу бэкапа из таблицы."""
        selected = self.tree.selection()
        if not selected:
            return None
        item = self.tree.item(selected[0])
        saved_path = self._history_paths.get(int(item["values"][0]))
        if saved_path and Path(saved_path).is_file():
            return saved_path
        fn = item["values"][3]
        b_dir = BackupService._get_backup_directory()
        target = b_dir / fn
        if target.is_file():
            return str(target)
        return None

    def _on_create_backup_click(self) -> None:
        """Запуск создания бэкапа в фоновом потоке."""
        if self._is_busy:
            return

        def task():
            try:
                res = BackupService.create_backup(self.session, backup_type="MANUAL")
                self.after(
                    0,
                    lambda: self._on_backup_success(res["file_name"], res.get("file_size", 0)),
                )
            except Exception as e:
                self.after(0, self._on_operation_error, "Создание копии", e)

        self._set_busy(True, "Создание резервной копии базы данных (WITH CHECKSUM)...")
        threading.Thread(target=task, daemon=True).start()

    def _on_backup_success(self, file_name: str, size_bytes: int):
        self._set_busy(False, f"Резервная копия создана: {file_name}")
        self.refresh_history()
        sz_mb = size_bytes / (1024 * 1024) if size_bytes else 0
        messagebox.showinfo(
            "Успех",
            f"Резервная копия базы данных успешно создана!\n\n"
            f"Файл: {file_name}\n"
            f"Размер: {sz_mb:.2f} МБ\n"
            f"Контрольная сумма CHECKSUM проверена.",
        )

    def _on_verify_backup_click(self) -> None:
        """Проверка контрольной суммы копии (RESTORE VERIFYONLY)."""
        if self._is_busy:
            return

        sel_file = self._get_selected_backup_file()
        if not sel_file:
            # Предлагаем выбрать вручную через диалог
            sel_file = filedialog.askopenfilename(
                title="Выберите файл резервной копии для проверки",
                filetypes=[("Копии базы данных", "*.phbdb *.bak"), ("Все файлы", "*.*")],
                initialdir=str(BackupService._get_backup_directory()),
            )
            if not sel_file:
                return

        def task():
            try:
                BackupService.verify_backup(self.session, sel_file)
                self.after(
                    0,
                    lambda: self._on_verify_success(Path(sel_file).name),
                )
            except Exception as e:
                self.after(0, self._on_operation_error, "Проверка копии", e)

        self._set_busy(True, f"Проверка контрольной суммы {Path(sel_file).name}...")
        threading.Thread(target=task, daemon=True).start()

    def _on_verify_success(self, file_name: str):
        self._set_busy(False, f"Копия валидна: {file_name}")
        self.refresh_history()
        messagebox.showinfo(
            "Проверка успешна",
            f"Файл «{file_name}» успешно проверен командой RESTORE VERIFYONLY.\n"
            f"Контрольные суммы страниц базы данных корректны.",
        )

    def _on_restore_click(self) -> None:
        """Запуск процедуры восстановления."""
        if self._is_busy:
            return

        sel_file = self._get_selected_backup_file()
        if not sel_file or not Path(sel_file).is_file():
            sel_file = filedialog.askopenfilename(
                title="Выберите файл резервной копии для восстановления",
                filetypes=[("Копии базы данных", "*.phbdb *.bak"), ("Все файлы", "*.*")],
                initialdir=str(BackupService._get_backup_directory()),
            )
            if not sel_file:
                return

        from app.config import config
        expected_db = config.db_name

        def on_confirmed(password: str, dbname: str):
            def restore_task():
                try:
                    res = BackupService.restore_database(
                        caller=self.session,
                        backup_file_path=sel_file,
                        admin_password=password,
                        confirm_db_name=dbname,
                    )
                    self.after(0, lambda: self._on_restore_success(res))
                except Exception as e:
                    self.after(0, self._on_operation_error, "Восстановление базы данных", e)

            self._set_busy(True, f"Выполняется восстановление базы из {Path(sel_file).name}...")
            threading.Thread(target=restore_task, daemon=True).start()

        RestoreConfirmDialog(self, expected_db, on_confirmed)

    def _on_restore_success(self, result: dict[str, Any]):
        self._set_busy(False, "База данных успешно восстановлена.")
        restored_cnt = result.get("restored_events_count", 0)
        pre_file = result.get("pre_restore_backup", "")

        messagebox.showinfo(
            "Восстановление завершено",
            f"База данных успешно восстановлена из архивной копии!\n\n"
            f"• Страховочная копия текущей БД: {pre_file}\n"
            f"• Сохранено и возвращено событий журнала: {restored_cnt}\n\n"
            f"В целях безопасности текущая сессия завершается.\n"
            f"Пожалуйста, выполните повторный вход в систему.",
        )
        # Принудительный логаут администратора согласно требованиям ТЗ
        self.on_logout()

    def _on_operation_error(self, operation_name: str, error: Exception):
        self._set_busy(False, f"Ошибка: {error}")
        self.refresh_history()
        messagebox.showerror(
            f"Ошибка: {operation_name}",
            f"Не удалось завершить операцию «{operation_name}»:\n\n{error}",
        )

