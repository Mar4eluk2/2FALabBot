"""
Вкладка централизованного журнала событий (EventLog).
Реализует:
- Просмотр событий с серверной пагинацией (200 записей на страницу);
- Сортировку по клику на заголовки столбцов (whitelist);
- Фильтрацию по периоду (местное время), категории, уровню, коду события, результату, способу входа, пользователю и тексту;
- Отображение времени в локальном часовом поясе.
"""

from __future__ import annotations

import datetime
import sqlite3
from tkinter import ttk, messagebox
import customtkinter as ctk

from app.services import UserSession
from app.services import sql_audit
from app.services.event_log_service import EventLogService, ALLOWED_SORT_COLUMNS, fallback_status
from app.ui.formatting import utc_to_local_str


class EventLogTab(ctk.CTkFrame):
    def __init__(self, parent: ctk.CTkFrame, session: UserSession):
        super().__init__(parent)
        self.session = session

        # Состояние пагинации и сортировки
        self.current_page = 1
        self.page_size = 200
        self.total_records = 0
        self.sort_by = "event_time"
        self.sort_dir = "DESC"

        self._build_ui()

    def _build_ui(self) -> None:
        # 1. Верхняя панель фильтров
        filter_frame = ctk.CTkFrame(self)
        filter_frame.pack(fill="x", padx=10, pady=(10, 5))

        # Строка 1: Период (от / до в местном времени)
        row1 = ctk.CTkFrame(filter_frame, fg_color="transparent")
        row1.pack(fill="x", padx=10, pady=5)

        ctk.CTkLabel(row1, text="Период с:").pack(side="left", padx=5)
        self.entry_time_from = ctk.CTkEntry(row1, width=150, placeholder_text="ГГГГ-ММ-ДД ЧЧ:ММ")
        self.entry_time_from.pack(side="left", padx=5)

        ctk.CTkLabel(row1, text="по:").pack(side="left", padx=5)
        self.entry_time_to = ctk.CTkEntry(row1, width=150, placeholder_text="ГГГГ-ММ-ДД ЧЧ:ММ")
        self.entry_time_to.pack(side="left", padx=5)

        ctk.CTkLabel(row1, text="Категория:").pack(side="left", padx=(15, 5))
        self.combo_cat = ctk.CTkComboBox(
            row1,
            values=["ALL", "SYSTEM", "AUTH", "ACCESS", "USER_ACTION", "DATA", "BACKUP"],
            width=130,
        )
        self.combo_cat.set("ALL")
        self.combo_cat.pack(side="left", padx=5)

        ctk.CTkLabel(row1, text="Уровень:").pack(side="left", padx=(15, 5))
        self.combo_level = ctk.CTkComboBox(
            row1,
            values=["ALL", "DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
            width=120,
        )
        self.combo_level.set("ALL")
        self.combo_level.pack(side="left", padx=5)

        # Строка 2: Дополнительные фильтры и поиск
        row2 = ctk.CTkFrame(filter_frame, fg_color="transparent")
        row2.pack(fill="x", padx=10, pady=5)

        ctk.CTkLabel(row2, text="Код события:").pack(side="left", padx=5)
        self.entry_code = ctk.CTkEntry(row2, width=150, placeholder_text="LOGIN_SUCCESS")
        self.entry_code.pack(side="left", padx=5)

        ctk.CTkLabel(row2, text="Результат:").pack(side="left", padx=(15, 5))
        self.combo_result = ctk.CTkComboBox(row2, values=["ALL", "SUCCESS", "FAILURE", "NULL"], width=110)
        self.combo_result.set("ALL")
        self.combo_result.pack(side="left", padx=5)

        ctk.CTkLabel(row2, text="Вход:").pack(side="left", padx=(15, 5))
        self.combo_auth = ctk.CTkComboBox(row2, values=["ALL", "password", "telegram", "google", "NULL"], width=110)
        self.combo_auth.set("ALL")
        self.combo_auth.pack(side="left", padx=5)

        ctk.CTkLabel(row2, text="Пользователь:").pack(side="left", padx=(15, 5))
        self.entry_user = ctk.CTkEntry(row2, width=120, placeholder_text="логин")
        self.entry_user.pack(side="left", padx=5)

        # Строка 3: Поиск и кнопки управления
        row3 = ctk.CTkFrame(filter_frame, fg_color="transparent")
        row3.pack(fill="x", padx=10, pady=5)

        ctk.CTkLabel(row3, text="Поиск в сообщении:").pack(side="left", padx=5)
        self.entry_search = ctk.CTkEntry(row3, width=220, placeholder_text="текст ошибки или действия...")
        self.entry_search.pack(side="left", padx=5)

        btn_apply = ctk.CTkButton(
            row3, text="🔍 Применить", width=110, command=self._on_search_click
        )
        btn_apply.pack(side="left", padx=8)

        btn_reset = ctk.CTkButton(
            row3, text="Сброс", fg_color="#4B5563", hover_color="#374151", width=80, command=self._on_reset_filters
        )
        btn_reset.pack(side="left", padx=5)

        # Анализ инцидентов
        if self.session.role_name == "admin":
            btn_incidents = ctk.CTkButton(
                row3, text="🚨 Инциденты (24ч)", fg_color="#DC2626", hover_color="#B91C1C",
                width=135, command=self._on_show_incidents,
            )
            btn_incidents.pack(side="right", padx=5)

        # 2. Таблица журнала событий (ttk.Treeview)
        table_frame = ctk.CTkFrame(self)
        table_frame.pack(fill="both", expand=True, padx=10, pady=5)

        self.columns = ("id", "time", "cat", "level", "code", "res", "user", "auth", "src", "msg")
        self.tree = ttk.Treeview(table_frame, columns=self.columns, show="headings", selectmode="browse")

        # Заголовки таблицы с поддержкой сортировки по клику
        col_headers = {
            "id": ("ID", "log_id", 50),
            "time": ("Время (Местное)", "event_time", 140),
            "cat": ("Категория", "category", 100),
            "level": ("Уровень", "level", 80),
            "code": ("Код события", "event_code", 160),
            "res": ("Результат", "result", 90),
            "user": ("Пользователь", "actor_login", 110),
            "auth": ("Вход", "auth_method", 80),
            "src": ("Источник", "source", 70),
            "msg": ("Сообщение", "message", 360),
        }

        for c_id, (header_text, sort_field, width) in col_headers.items():
            self.tree.heading(
                c_id,
                text=header_text,
                command=lambda sf=sort_field: self._on_sort_click(sf),
            )
            self.tree.column(c_id, width=width, anchor="center" if c_id in ("id", "level", "res", "auth", "src") else "w")

        v_scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=v_scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        v_scroll.pack(side="right", fill="y")

        # 3. Нижняя панель серверной пагинации
        pag_frame = ctk.CTkFrame(self, height=45)
        pag_frame.pack(fill="x", padx=10, pady=(5, 10))

        self.btn_prev = ctk.CTkButton(pag_frame, text="◀ Назад", width=90, command=self._prev_page)
        self.btn_prev.pack(side="left", padx=10, pady=8)

        self.lbl_page_info = ctk.CTkLabel(
            pag_frame,
            text="Страница 1 из 1 (всего записей: 0)",
            font=ctk.CTkFont(size=13, weight="bold"),
        )
        self.lbl_page_info.pack(side="left", padx=15, pady=8)

        self.btn_next = ctk.CTkButton(pag_frame, text="Вперёд ▶", width=90, command=self._next_page)
        self.btn_next.pack(side="left", padx=10, pady=8)

        self.lbl_sort_info = ctk.CTkLabel(
            pag_frame,
            text=f"Сортировка: {self.sort_by} ({self.sort_dir})",
            font=ctk.CTkFont(size=12, slant="italic"),
            text_color="#9CA3AF",
        )
        self.lbl_sort_info.pack(side="right", padx=15, pady=8)

        self.lbl_pipeline = ctk.CTkLabel(self, text="", anchor="w")
        self.lbl_pipeline.pack(fill="x", padx=15, pady=(0, 5))

    def _refresh_pipeline_status(self) -> None:
        try:
            status = fallback_status()
            count = status["pending_files"] + status["in_memory"]
            queue = f"Очередь: {count}"
            if status["oldest"] is not None:
                minutes = max(0, int((datetime.datetime.now(datetime.timezone.utc) - status["oldest"]).total_seconds() // 60))
                queue += f", старейшая запись: {minutes} мин"
            if status["quarantined"]:
                queue += f", карантин: {status['quarantined']}"
            if status["error"]:
                queue += f" · {status['error']}"
        except OSError:
            queue = "Состояние аварийной очереди недоступно"
        try:
            last, failed = sql_audit.read_import_status()
            imported = f"SQL Audit: {last:%Y-%m-%d %H:%M:%S} UTC" if last else "SQL Audit: ожидание успешного импорта"
            if failed:
                imported += ", ошибка импорта"
        except (OSError, sqlite3.Error, ValueError):
            imported = "SQL Audit: состояние недоступно"
        self.lbl_pipeline.configure(text=f"{queue} · {imported}")

    def _parse_filter_times(self) -> tuple[datetime.datetime | None, datetime.datetime | None]:
        """Парсит дату/время из полей ввода (местное время) и переводит в UTC для запроса к БД."""
        t_from_str = self.entry_time_from.get().strip()
        t_to_str = self.entry_time_to.get().strip()

        t_from: datetime.datetime | None = None
        t_to: datetime.datetime | None = None

        date_formats = ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d")

        if t_from_str:
            for fmt in date_formats:
                try:
                    local_dt = datetime.datetime.strptime(t_from_str, fmt)
                    # Привязываем локальный часовой пояс
                    local_dt = local_dt.astimezone()
                    t_from = local_dt.astimezone(datetime.timezone.utc)
                    break
                except ValueError:
                    pass
            if not t_from:
                messagebox.showerror("Ошибка", f"Неверный формат даты 'с': {t_from_str}\nИспользуйте формат ГГГГ-ММ-ДД ЧЧ:ММ")
                return None, None

        if t_to_str:
            for fmt in date_formats:
                try:
                    local_dt = datetime.datetime.strptime(t_to_str, fmt)
                    local_dt = local_dt.astimezone()
                    t_to = local_dt.astimezone(datetime.timezone.utc)
                    break
                except ValueError:
                    pass
            if not t_to:
                messagebox.showerror("Ошибка", f"Неверный формат даты 'по': {t_to_str}\nИспользуйте формат ГГГГ-ММ-ДД ЧЧ:ММ")
                return None, None

        return t_from, t_to

    def refresh_logs(self) -> bool:
        """Загружает страницу событий из БД."""
        self._refresh_pipeline_status()
        t_from, t_to = self._parse_filter_times()
        if t_from is None and self.entry_time_from.get().strip():
            return False
        if t_to is None and self.entry_time_to.get().strip():
            return False

        for item in self.tree.get_children():
            self.tree.delete(item)

        try:
            items, total = EventLogService.query_events(
                caller=self.session,
                page=self.current_page,
                page_size=self.page_size,
                sort_by=self.sort_by,
                sort_dir=self.sort_dir,
                time_from=t_from,
                time_to=t_to,
                category=self.combo_cat.get(),
                level=self.combo_level.get(),
                event_code=self.entry_code.get(),
                actor_login=self.entry_user.get(),
                result=self.combo_result.get(),
                auth_method=self.combo_auth.get(),
                search_query=self.entry_search.get(),
            )
            self.total_records = total

            for row in items:
                loc_time = utc_to_local_str(row.get("event_time"))
                self.tree.insert(
                    "",
                    "end",
                    values=(
                        row["log_id"],
                        loc_time,
                        row.get("category") or "",
                        row.get("level") or "",
                        row.get("event_code") or "",
                        row.get("result") or "—",
                        row.get("actor_login") or "—",
                        row.get("auth_method") or "—",
                        row.get("source") or "app",
                        row.get("message") or "",
                    ),
                )

            # Обновление элементов пагинации
            total_pages = max(1, (self.total_records + self.page_size - 1) // self.page_size)
            self.lbl_page_info.configure(
                text=f"Страница {self.current_page} из {total_pages} (всего записей: {self.total_records})"
            )
            self.lbl_sort_info.configure(text=f"Сортировка: {self.sort_by} ({self.sort_dir})")

            self.btn_prev.configure(state="normal" if self.current_page > 1 else "disabled")
            self.btn_next.configure(state="normal" if self.current_page < total_pages else "disabled")
            return True

        except Exception:
            messagebox.showerror("Ошибка загрузки", "Не удалось загрузить журнал событий.")
            return False

    def _on_sort_click(self, column_field: str) -> None:
        """Обработка клика по заголовку для сортировки."""
        if self.sort_by == column_field:
            self.sort_dir = "ASC" if self.sort_dir == "DESC" else "DESC"
        else:
            self.sort_by = column_field
            self.sort_dir = "DESC"
        self.current_page = 1
        self.refresh_logs()

    def _on_search_click(self) -> None:
        self.current_page = 1
        self.refresh_logs()

    def _on_reset_filters(self) -> None:
        self.entry_time_from.delete(0, "end")
        self.entry_time_to.delete(0, "end")
        self.combo_cat.set("ALL")
        self.combo_level.set("ALL")
        self.entry_code.delete(0, "end")
        self.entry_user.delete(0, "end")
        self.combo_result.set("ALL")
        self.combo_auth.set("ALL")
        self.entry_search.delete(0, "end")
        self.current_page = 1
        self.sort_by = "event_time"
        self.sort_dir = "DESC"
        self.refresh_logs()

    def _prev_page(self) -> None:
        if self.current_page > 1:
            self.current_page -= 1
            self.refresh_logs()

    def _next_page(self) -> None:
        total_pages = max(1, (self.total_records + self.page_size - 1) // self.page_size)
        if self.current_page < total_pages:
            self.current_page += 1
            self.refresh_logs()

    def _on_show_incidents(self) -> None:
        """Показывает сводку обнаруженных инцидентов ИБ за последние 24 часа (мини-SIEM)."""
        try:
            res = EventLogService.detect_security_incidents(self.session, hours=24)
            lines = [
                f"Анализ событий безопасности за последние {res['hours']} ч:",
                f"• Блокировок аккаунтов (ACCOUNT_LOCKED): {res['locked_count']}",
                f"• Отказов доступа (ACCESS_DENIED): {res['access_denied_count']}",
                f"• Критических событий / нарушений целостности: {res['critical_count']}",
            ]
            if res["bruteforce_suspects"]:
                lines.append("\nПодозрение на перебор пароля (>=3 неудач):")
                for s in res["bruteforce_suspects"]:
                    lines.append(f"  - {s['actor']}: {s['attempts']} попыток")
            if res["recent_incidents"]:
                lines.append("\nПоследние инциденты:")
                for inc in res["recent_incidents"][:8]:
                    t_str = utc_to_local_str(inc["event_time"])
                    lines.append(f"  [{t_str}] {inc['event_code']} ({inc['actor_login']}): {inc['message'][:60]}")

            title = "🚨 Обнаружены инциденты ИБ" if res["has_alerts"] else "✅ Инциденты ИБ (24ч)"
            if res["has_alerts"]:
                messagebox.showwarning(title, "\n".join(lines))
            else:
                messagebox.showinfo(title, "\n".join(lines) + "\n\nПодозрительной активности не выявлено.")
        except Exception as e:
            messagebox.showerror("Ошибка анализа ИБ", str(e))

