"""
Вкладка фармацевта:
- Каталог медикаментов и актуальные складские остатки (fn_GetMedicineStock);
- Оформление продаж препаратов (sp_ProcessSale);
- Пополнение склада новыми партиями (sp_RestockMedicine);
- Контроль партий с истекающим сроком годности (fn_GetExpiredBatches).
"""

from __future__ import annotations

import datetime
from tkinter import ttk, messagebox
import customtkinter as ctk

from app.services import UserSession, ServiceError
from app.services.pharmacy_service import PharmacyService


class PharmacistTab(ctk.CTkFrame):
    def __init__(self, parent: ctk.CTkFrame, session: UserSession):
        super().__init__(parent)
        self.session = session
        self._build_ui()
        self.refresh_all()

    def _build_ui(self) -> None:
        self.subtabs = ctk.CTkTabview(self, corner_radius=8)
        self.subtabs.pack(fill="both", expand=True, padx=10, pady=10)

        self.tab_stock = self.subtabs.add("Остатки медикаментов")
        self.tab_sale = self.subtabs.add("Оформление продажи")
        self.tab_restock = self.subtabs.add("Приход партии на склад")
        self.tab_expired = self.subtabs.add("Контроль сроков годности")

        self._build_stock_tab()
        self._build_sale_tab()
        self._build_restock_tab()
        self._build_expired_tab()

    def _build_stock_tab(self) -> None:
        top_bar = ctk.CTkFrame(self.tab_stock)
        top_bar.pack(fill="x", padx=10, pady=(10, 5))

        btn_ref = ctk.CTkButton(top_bar, text="🔄 Обновить остатки", command=self.refresh_stock)
        btn_ref.pack(side="left", padx=5, pady=5)

        table_frame = ctk.CTkFrame(self.tab_stock)
        table_frame.pack(fill="both", expand=True, padx=10, pady=5)

        cols = ("id", "name", "inn", "cat", "form", "prescr", "stock")
        self.tree_stock = ttk.Treeview(table_frame, columns=cols, show="headings", selectmode="browse")

        self.tree_stock.heading("id", text="ID")
        self.tree_stock.heading("name", text="Наименование")
        self.tree_stock.heading("inn", text="Международное (МНН)")
        self.tree_stock.heading("cat", text="Категория")
        self.tree_stock.heading("form", text="Форма выпуска")
        self.tree_stock.heading("prescr", text="По рецепту")
        self.tree_stock.heading("stock", text="Остаток (упак.)")

        self.tree_stock.column("id", width=40, anchor="center")
        self.tree_stock.column("name", width=170)
        self.tree_stock.column("inn", width=170)
        self.tree_stock.column("cat", width=160)
        self.tree_stock.column("form", width=180)
        self.tree_stock.column("prescr", width=90, anchor="center")
        self.tree_stock.column("stock", width=110, anchor="center")

        scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree_stock.yview)
        self.tree_stock.configure(yscrollcommand=scroll.set)

        self.tree_stock.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

    def _build_sale_tab(self) -> None:
        form_frame = ctk.CTkFrame(self.tab_sale)
        form_frame.pack(fill="x", padx=10, pady=10)

        lbl_title = ctk.CTkLabel(form_frame, text="Регистрация розничной продажи", font=ctk.CTkFont(size=14, weight="bold"))
        lbl_title.grid(row=0, column=0, columnspan=4, padx=10, pady=(10, 15), sticky="w")

        ctk.CTkLabel(form_frame, text="Партия (Batch):").grid(row=1, column=0, padx=10, pady=5, sticky="e")
        self.combo_sale_batch = ctk.CTkComboBox(form_frame, width=320, values=[])
        self.combo_sale_batch.grid(row=1, column=1, padx=10, pady=5, sticky="w")

        ctk.CTkLabel(form_frame, text="Количество (упак.):").grid(row=1, column=2, padx=10, pady=5, sticky="e")
        self.entry_sale_qty = ctk.CTkEntry(form_frame, width=90, placeholder_text="1")
        self.entry_sale_qty.insert(0, "1")
        self.entry_sale_qty.grid(row=1, column=3, padx=10, pady=5, sticky="w")

        ctk.CTkLabel(form_frame, text="Покупатель:").grid(row=2, column=0, padx=10, pady=5, sticky="e")
        self.combo_sale_customer = ctk.CTkComboBox(form_frame, width=320, values=[])
        self.combo_sale_customer.grid(row=2, column=1, padx=10, pady=5, sticky="w")

        self.btn_submit_sale = ctk.CTkButton(
            form_frame, text="💳 Провести продажу", fg_color="#10B981", hover_color="#059669",
            command=self._on_process_sale,
        )
        self.btn_submit_sale.grid(row=2, column=2, columnspan=2, padx=10, pady=10, sticky="ew")

        # История продаж
        lbl_hist = ctk.CTkLabel(self.tab_sale, text="Последние проведенные продажи:", font=ctk.CTkFont(size=13, weight="bold"))
        lbl_hist.pack(anchor="w", padx=15, pady=(10, 5))

        hist_frame = ctk.CTkFrame(self.tab_sale)
        hist_frame.pack(fill="both", expand=True, padx=10, pady=5)

        h_cols = ("sale_id", "date", "pharmacist", "customer", "total")
        self.tree_sales = ttk.Treeview(hist_frame, columns=h_cols, show="headings", selectmode="browse")

        self.tree_sales.heading("sale_id", text="Чек №")
        self.tree_sales.heading("date", text="Дата и время")
        self.tree_sales.heading("pharmacist", text="Фармацевт")
        self.tree_sales.heading("customer", text="Покупатель")
        self.tree_sales.heading("total", text="Итоговая сумма (тг)")

        self.tree_sales.column("sale_id", width=60, anchor="center")
        self.tree_sales.column("date", width=140)
        self.tree_sales.column("pharmacist", width=160)
        self.tree_sales.column("customer", width=180)
        self.tree_sales.column("total", width=120, anchor="e")

        h_scroll = ttk.Scrollbar(hist_frame, orient="vertical", command=self.tree_sales.yview)
        self.tree_sales.configure(yscrollcommand=h_scroll.set)

        self.tree_sales.pack(side="left", fill="both", expand=True)
        h_scroll.pack(side="right", fill="y")

    def _build_restock_tab(self) -> None:
        form = ctk.CTkFrame(self.tab_restock)
        form.pack(fill="x", padx=15, pady=15)

        lbl_title = ctk.CTkLabel(form, text="Приемка и оприходование новой партии", font=ctk.CTkFont(size=14, weight="bold"))
        lbl_title.grid(row=0, column=0, columnspan=4, padx=10, pady=(10, 15), sticky="w")

        ctk.CTkLabel(form, text="Препарат:").grid(row=1, column=0, padx=10, pady=5, sticky="e")
        self.combo_restock_med = ctk.CTkComboBox(form, width=320, values=[])
        self.combo_restock_med.grid(row=1, column=1, padx=10, pady=5, sticky="w")

        ctk.CTkLabel(form, text="Поставщик:").grid(row=1, column=2, padx=10, pady=5, sticky="e")
        self.combo_restock_sup = ctk.CTkComboBox(form, width=280, values=[])
        self.combo_restock_sup.grid(row=1, column=3, padx=10, pady=5, sticky="w")

        ctk.CTkLabel(form, text="Номер партии:").grid(row=2, column=0, padx=10, pady=5, sticky="e")
        self.entry_batch_num = ctk.CTkEntry(form, width=320, placeholder_text="Например: BATCH-2026-001")
        self.entry_batch_num.grid(row=2, column=1, padx=10, pady=5, sticky="w")

        ctk.CTkLabel(form, text="Количество (упак.):").grid(row=2, column=2, padx=10, pady=5, sticky="e")
        self.entry_restock_qty = ctk.CTkEntry(form, width=280, placeholder_text="100")
        self.entry_restock_qty.grid(row=2, column=3, padx=10, pady=5, sticky="w")

        ctk.CTkLabel(form, text="Цена за единицу (тг):").grid(row=3, column=0, padx=10, pady=5, sticky="e")
        self.entry_restock_price = ctk.CTkEntry(form, width=320, placeholder_text="250.00")
        self.entry_restock_price.grid(row=3, column=1, padx=10, pady=5, sticky="w")

        ctk.CTkLabel(form, text="Дата пр-ва (ГГГГ-ММ-ДД):").grid(row=3, column=2, padx=10, pady=5, sticky="e")
        today_str = datetime.date.today().strftime("%Y-%m-%d")
        self.entry_mfg_date = ctk.CTkEntry(form, width=280)
        self.entry_mfg_date.insert(0, today_str)
        self.entry_mfg_date.grid(row=3, column=3, padx=10, pady=5, sticky="w")

        ctk.CTkLabel(form, text="Срок годности (ГГГГ-ММ-ДД):").grid(row=4, column=0, padx=10, pady=5, sticky="e")
        next_year_str = (datetime.date.today() + datetime.timedelta(days=730)).strftime("%Y-%m-%d")
        self.entry_exp_date = ctk.CTkEntry(form, width=320)
        self.entry_exp_date.insert(0, next_year_str)
        self.entry_exp_date.grid(row=4, column=1, padx=10, pady=5, sticky="w")

        btn_save_batch = ctk.CTkButton(
            form, text="📥 Сохранить партию на склад", fg_color="#3B82F6", hover_color="#2563EB",
            command=self._on_restock,
        )
        btn_save_batch.grid(row=5, column=1, columnspan=2, padx=10, pady=(15, 10), sticky="ew")

    def _build_expired_tab(self) -> None:
        top_bar = ctk.CTkFrame(self.tab_expired)
        top_bar.pack(fill="x", padx=10, pady=(10, 5))

        btn_ref = ctk.CTkButton(top_bar, text="Проверить сроки годности", command=self.refresh_expired)
        btn_ref.pack(side="left", padx=5, pady=5)
        self.lbl_expired = ctk.CTkLabel(top_bar, text="")
        self.lbl_expired.pack(side="left", padx=10, pady=5)

        table_frame = ctk.CTkFrame(self.tab_expired)
        table_frame.pack(fill="both", expand=True, padx=10, pady=5)

        cols = ("id", "batch", "med", "sup", "qty", "price", "mfg", "exp", "days")
        self.tree_expired = ttk.Treeview(table_frame, columns=cols, show="headings", selectmode="browse")

        self.tree_expired.heading("id", text="ID")
        self.tree_expired.heading("batch", text="№ Партии")
        self.tree_expired.heading("med", text="Препарат")
        self.tree_expired.heading("sup", text="Поставщик")
        self.tree_expired.heading("qty", text="Остаток")
        self.tree_expired.heading("price", text="Цена (тг)")
        self.tree_expired.heading("mfg", text="Дата пр-ва")
        self.tree_expired.heading("exp", text="Срок годности")
        self.tree_expired.heading("days", text="Дней осталось")

        self.tree_expired.column("id", width=40, anchor="center")
        self.tree_expired.column("batch", width=120)
        self.tree_expired.column("med", width=180)
        self.tree_expired.column("sup", width=140)
        self.tree_expired.column("qty", width=70, anchor="center")
        self.tree_expired.column("price", width=70, anchor="e")
        self.tree_expired.column("mfg", width=90, anchor="center")
        self.tree_expired.column("exp", width=90, anchor="center")
        self.tree_expired.column("days", width=100, anchor="center")

        scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree_expired.yview)
        self.tree_expired.configure(yscrollcommand=scroll.set)

        self.tree_expired.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

    def refresh_all(self) -> None:
        self.refresh_stock()
        self.refresh_sale_form()
        self.refresh_sales_history()
        self.refresh_restock_form()
        self.refresh_expired()

    def refresh_stock(self) -> None:
        for it in self.tree_stock.get_children():
            self.tree_stock.delete(it)
        try:
            meds = PharmacyService.list_medicines(self.session)
            for m in meds:
                prescr_str = "Да" if m.get("prescription_required") else "Нет"
                self.tree_stock.insert(
                    "", "end",
                    values=(
                        m["medicine_id"],
                        m["name"],
                        m.get("international_name") or "",
                        m.get("category_name") or "",
                        m.get("dosage_form") or "",
                        prescr_str,
                        m.get("current_stock", 0),
                    ),
                )
        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось обновить остатки: {e}")

    def refresh_sale_form(self) -> None:
        try:
            batches = PharmacyService.list_batches(self.session)
            # Фильтруем только партии с остатком > 0
            active_batches = [b for b in batches if b["quantity"] > 0]
            items = [f"#{b['batch_id']} | {b['medicine_name']} ({b['batch_number']}) — {b['quantity']} шт. по {b['unit_price']} тг" for b in active_batches]
            self.combo_sale_batch.configure(values=items)
            if items:
                self.combo_sale_batch.set(items[0])

            customers = PharmacyService.list_customers(self.session)
            c_items = ["0 | Розничный покупатель (без скидки)"] + [f"{c['customer_id']} | {c['full_name']} (скидка {c['discount_rate']}%)" for c in customers]
            self.combo_sale_customer.configure(values=c_items)
            self.combo_sale_customer.set(c_items[0])
        except Exception:
            pass

    def refresh_sales_history(self) -> None:
        for it in self.tree_sales.get_children():
            self.tree_sales.delete(it)
        try:
            sales = PharmacyService.list_recent_sales(self.session, limit=40)
            for s in sales:
                d_str = str(s["sale_date"])[:19] if s.get("sale_date") else ""
                self.tree_sales.insert(
                    "", "end",
                    values=(
                        s["sale_id"],
                        d_str,
                        s.get("pharmacist_name") or "",
                        s.get("customer_name") or "",
                        f"{s.get('total_amount', 0):.2f}",
                    ),
                )
        except Exception:
            pass

    def refresh_restock_form(self) -> None:
        try:
            meds = PharmacyService.list_medicines(self.session)
            m_items = [f"{m['medicine_id']} | {m['name']}" for m in meds]
            self.combo_restock_med.configure(values=m_items)
            if m_items:
                self.combo_restock_med.set(m_items[0])

            sups = PharmacyService.list_suppliers(self.session)
            s_items = [f"{s['supplier_id']} | {s['name']}" for s in sups]
            self.combo_restock_sup.configure(values=s_items)
            if s_items:
                self.combo_restock_sup.set(s_items[0])
        except Exception:
            pass

    def refresh_expired(self) -> None:
        try:
            exp_list = PharmacyService.get_expired_batches(self.session)
            for item in self.tree_expired.get_children():
                self.tree_expired.delete(item)
            for b in exp_list:
                days_left = b["days_until_expiry"]
                status_days = f"Просрочена ({-days_left} дн.)" if days_left < 0 else f"{days_left} дн." if days_left else "Истекает сегодня"
                self.tree_expired.insert(
                    "", "end",
                    values=(
                        b["batch_id"],
                        b["batch_number"],
                        b["medicine_name"],
                        b["supplier_name"],
                        b["quantity"],
                        b["unit_price"],
                        b["manufacture_date"],
                        b["expiry_date"],
                        status_days,
                    ),
                )
            status = f"Найдено партий: {len(exp_list)}" if exp_list else "Нет просроченных партий и партий со сроком до 30 дней"
            self.lbl_expired.configure(text=f"{status} · проверено в {datetime.datetime.now():%H:%M:%S}")
        except Exception as e:
            self.lbl_expired.configure(text="Проверка завершилась ошибкой")
            messagebox.showerror("Ошибка", f"Не удалось загрузить просроченные партии: {e}")

    def _on_process_sale(self) -> None:
        batch_val = self.combo_sale_batch.get()
        if not batch_val:
            messagebox.showwarning("Внимание", "Выберите партию для продажи.")
            return

        batch_id = int(batch_val.split("|")[0].replace("#", "").strip())

        try:
            qty = int(self.entry_sale_qty.get().strip())
            if qty <= 0:
                raise ValueError()
        except ValueError:
            messagebox.showerror("Ошибка", "Количество должно быть целым положительным числом.")
            return

        cust_val = self.combo_sale_customer.get()
        cust_id = int(cust_val.split("|")[0].strip()) if cust_val else 0
        customer_id = cust_id if cust_id > 0 else None

        try:
            sale_id = PharmacyService.process_sale(self.session, batch_id=batch_id, quantity=qty, customer_id=customer_id)
            messagebox.showinfo("Успех", f"✅ Продажа №{sale_id} успешно оформлена!")
            self.refresh_stock()
            self.refresh_sale_form()
            self.refresh_sales_history()
        except Exception as e:
            messagebox.showerror("Ошибка продажи", str(e))

    def _on_restock(self) -> None:
        med_val = self.combo_restock_med.get()
        sup_val = self.combo_restock_sup.get()
        if not med_val or not sup_val:
            messagebox.showwarning("Внимание", "Выберите медикамент и поставщика.")
            return

        med_id = int(med_val.split("|")[0].strip())
        sup_id = int(sup_val.split("|")[0].strip())
        batch_num = self.entry_batch_num.get().strip()
        if not batch_num:
            messagebox.showerror("Ошибка", "Введите номер партии.")
            return

        try:
            qty = int(self.entry_restock_qty.get().strip())
            price = float(self.entry_restock_price.get().strip())
            mfg_date = datetime.date.fromisoformat(self.entry_mfg_date.get().strip())
            exp_date = datetime.date.fromisoformat(self.entry_exp_date.get().strip())
        except Exception as e:
            messagebox.showerror("Ошибка ввода", f"Проверьте правильность введенных чисел и дат (ГГГГ-ММ-ДД):\n{e}")
            return

        try:
            batch_id = PharmacyService.restock_batch(
                self.session,
                medicine_id=med_id,
                supplier_id=sup_id,
                batch_number=batch_num,
                quantity=qty,
                unit_price=price,
                manufacture_date=mfg_date,
                expiry_date=exp_date,
            )
            messagebox.showinfo("Успех", f"✅ Новая партия #{batch_id} успешно сохранена на склад!")
            self.refresh_stock()
            self.refresh_sale_form()
            self.refresh_expired()
        except Exception as e:
            messagebox.showerror("Ошибка пополнения склада", str(e))
