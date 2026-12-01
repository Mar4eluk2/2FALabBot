"""
Сервис предметной области аптеки:
- Каталог медикаментов и категорий;
- Складские партии и контроль срока годности;
- Оформление продаж медикаментов клиентам;
- Проверка прав: доступ разрешен только ролям 'pharmacist' и 'admin'.
"""

from __future__ import annotations

import datetime
from typing import Any
from app.db.connection import get_cursor
from app.logging_ import log_access_event, log_db_event
from app.services import AccessDeniedError, ServiceError, UserSession


class PharmacyService:
    @staticmethod
    def _assert_pharmacist_or_admin(caller: UserSession) -> None:
        if caller.role_name not in ("pharmacist", "admin"):
            log_access_event(
                "ACCESS_DENIED",
                user=caller.login,
                message=f"Отказ доступа к аптечным операциям с ролью '{caller.role_name}'",
            )
            raise AccessDeniedError(
                f"Доступ запрещен: роль '{caller.role_name}' не имеет доступа к складским и аптечным операциям."
            )

    @classmethod
    def list_medicines(cls, caller: UserSession) -> list[dict[str, Any]]:
        """Возвращает медикаменты с текущим остатком на складе через функцию fn_GetMedicineStock."""
        cls._assert_pharmacist_or_admin(caller)

        with get_cursor() as cursor:
            cursor.execute(
                """
                SELECT 
                    m.medicine_id,
                    m.name,
                    m.international_name,
                    c.category_name,
                    m.dosage_form,
                    m.prescription_required,
                    dbo.fn_GetMedicineStock(m.medicine_id) AS current_stock
                FROM dbo.Medicines m
                JOIN dbo.Categories c ON m.category_id = c.category_id
                ORDER BY m.name ASC;
                """
            )
            columns = [col[0] for col in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()]

    @classmethod
    def list_categories(cls, caller: UserSession) -> list[dict[str, Any]]:
        """Возвращает справочник категорий препаратов."""
        cls._assert_pharmacist_or_admin(caller)

        with get_cursor() as cursor:
            cursor.execute("SELECT category_id, category_name, description FROM dbo.Categories ORDER BY category_name;")
            columns = [col[0] for col in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()]

    @classmethod
    def list_suppliers(cls, caller: UserSession) -> list[dict[str, Any]]:
        """Возвращает справочник поставщиков."""
        cls._assert_pharmacist_or_admin(caller)

        with get_cursor() as cursor:
            cursor.execute("SELECT supplier_id, name, contact_phone, email FROM dbo.Suppliers ORDER BY name;")
            columns = [col[0] for col in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()]

    @classmethod
    def list_batches(cls, caller: UserSession, medicine_id: int | None = None) -> list[dict[str, Any]]:
        """Возвращает список партий медикаментов."""
        cls._assert_pharmacist_or_admin(caller)

        query = """
        SELECT 
            b.batch_id,
            b.batch_number,
            m.name AS medicine_name,
            s.name AS supplier_name,
            b.quantity,
            b.unit_price,
            b.manufacture_date,
            b.expiry_date
        FROM dbo.StockBatches b
        JOIN dbo.Medicines m ON b.medicine_id = m.medicine_id
        JOIN dbo.Suppliers s ON b.supplier_id = s.supplier_id
        """
        params = []
        if medicine_id is not None:
            query += " WHERE b.medicine_id = ?"
            params.append(medicine_id)

        query += " ORDER BY b.expiry_date ASC;"

        with get_cursor() as cursor:
            cursor.execute(query, tuple(params))
            columns = [col[0] for col in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()]

    @classmethod
    def get_expired_batches(cls, caller: UserSession) -> list[dict[str, Any]]:
        """Возвращает просроченные или близкие к просрочке партии (через табличную функцию)."""
        cls._assert_pharmacist_or_admin(caller)

        with get_cursor() as cursor:
            cursor.execute("SELECT * FROM dbo.fn_GetExpiredBatches(NULL) ORDER BY expiry_date ASC;")
            columns = [col[0] for col in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()]

    @classmethod
    def restock_batch(
        cls,
        caller: UserSession,
        medicine_id: int,
        supplier_id: int,
        batch_number: str,
        quantity: int,
        unit_price: float,
        manufacture_date: datetime.date,
        expiry_date: datetime.date,
    ) -> int:
        """Пополнение склада новой партией препарата (вызывает хранимую процедуру sp_RestockMedicine)."""
        if caller.role_name != "pharmacist":
            raise AccessDeniedError("Пополнение склада разрешено только фармацевтам.")

        with get_cursor() as cursor:
            cursor.execute(
                """
                DECLARE @new_batch_id INT;
                EXEC dbo.sp_RestockMedicine
                    @medicine_id = ?,
                    @supplier_id = ?,
                    @batch_number = ?,
                    @quantity = ?,
                    @unit_price = ?,
                    @manufacture_date = ?,
                    @expiry_date = ?,
                    @performed_by = ?,
                    @batch_id = @new_batch_id OUTPUT;
                SELECT @new_batch_id;
                """,
                (
                    medicine_id,
                    supplier_id,
                    batch_number.strip(),
                    quantity,
                    unit_price,
                    manufacture_date,
                    expiry_date,
                    caller.user_id,
                ),
            )
            batch_id = cursor.fetchone()[0]
            log_db_event("STOCK_REPLENISHED", message=f"Пополнение склада: партия batch_id={batch_id}, medicine_id={medicine_id}, qty={quantity}", user=caller.login)
            return batch_id

    @classmethod
    def process_sale(
        cls,
        caller: UserSession,
        batch_id: int,
        quantity: int,
        customer_id: int | None = None,
    ) -> int:
        """Оформление продажи (вызывает транзакционную процедуру sp_ProcessSale)."""
        if caller.role_name != "pharmacist":
            log_access_event("ACCESS_DENIED", user=caller.login, message=f"Отказ в оформлении продажи пользователю с ролью '{caller.role_name}'")
            raise AccessDeniedError("Продажа препаратов разрешена только фармацевтам.")

        with get_cursor() as cursor:
            cursor.execute(
                """
                DECLARE @new_sale_id INT;
                EXEC dbo.sp_ProcessSale
                    @pharmacist_id = ?,
                    @customer_id = ?,
                    @batch_id = ?,
                    @quantity = ?,
                    @sale_id = @new_sale_id OUTPUT;
                SELECT @new_sale_id;
                """,
                (caller.user_id, customer_id, batch_id, quantity),
            )
            sale_id = cursor.fetchone()[0]
            log_db_event("SALE_CREATED", message=f"Оформлена продажа sale_id={sale_id}, партия batch_id={batch_id}, qty={quantity}", user=caller.login)
            return sale_id

    @staticmethod
    def _mask_phone(phone: str | None) -> str | None:
        """DLP-маскирование номера телефона для не-администраторов."""
        if not phone:
            return phone
        s = phone.strip()
        if len(s) <= 4:
            return "****"
        return s[:6] + "***-**-" + s[-2:] if len(s) >= 10 else s[:2] + "***" + s[-2:]

    @classmethod
    def list_customers(cls, caller: UserSession) -> list[dict[str, Any]]:
        """Список зарегистрированных клиентов и скидок (телефон маскируется для не-admin)."""
        cls._assert_pharmacist_or_admin(caller)

        with get_cursor() as cursor:
            cursor.execute("SELECT customer_id, full_name, phone, discount_rate FROM dbo.Customers ORDER BY full_name;")
            columns = [col[0] for col in cursor.description]
            items = [dict(zip(columns, row)) for row in cursor.fetchall()]

        if caller.role_name != "admin":
            for it in items:
                it["phone"] = cls._mask_phone(it.get("phone"))
        return items

    @classmethod
    def list_recent_sales(cls, caller: UserSession, limit: int = 50) -> list[dict[str, Any]]:
        """Список последних проведенных продаж."""
        cls._assert_pharmacist_or_admin(caller)

        with get_cursor() as cursor:
            cursor.execute(
                """
                SELECT TOP (?)
                    s.sale_id,
                    s.sale_date,
                    u.full_name AS pharmacist_name,
                    ISNULL(c.full_name, N'Розничный покупатель') AS customer_name,
                    s.total_amount
                FROM dbo.Sales s
                JOIN dbo.Users u ON s.pharmacist_id = u.user_id
                LEFT JOIN dbo.Customers c ON s.customer_id = c.customer_id
                ORDER BY s.sale_id DESC;
                """,
                (limit,),
            )
            columns = [col[0] for col in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()]

    # -------------------------------------------------------------------------
    # CRUD операции над медикаментами, поставщиками и клиентами (с аудитом DATA)
    # -------------------------------------------------------------------------

    @classmethod
    def create_medicine(
        cls,
        caller: UserSession,
        category_id: int,
        name: str,
        international_name: str | None = None,
        dosage_form: str | None = None,
        prescription_required: bool = False,
    ) -> int:
        cls._assert_pharmacist_or_admin(caller)
        from app.services.event_log_service import log_event

        with get_cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO dbo.Medicines (category_id, name, international_name, dosage_form, prescription_required)
                OUTPUT INSERTED.medicine_id
                VALUES (?, ?, ?, ?, ?);
                """,
                (category_id, name.strip(), international_name, dosage_form, 1 if prescription_required else 0),
            )
            med_id = cursor.fetchone()[0]

        log_event(
            category="DATA",
            event_code="MEDICINE_CREATED",
            level="INFO",
            result="SUCCESS",
            user=caller,
            message=f"Создан препарат: {name} (ID={med_id})",
            details={
                "medicine_id": med_id,
                "name": name,
                "category_id": category_id,
                "prescription_required": prescription_required,
            },
        )
        return med_id

    @classmethod
    def update_medicine(
        cls,
        caller: UserSession,
        medicine_id: int,
        category_id: int,
        name: str,
        international_name: str | None = None,
        dosage_form: str | None = None,
        prescription_required: bool = False,
    ) -> None:
        cls._assert_pharmacist_or_admin(caller)
        from app.services.event_log_service import log_event

        with get_cursor() as cursor:
            cursor.execute("SELECT category_id, name, international_name, dosage_form, prescription_required FROM dbo.Medicines WHERE medicine_id = ?", (medicine_id,))
            old_row = cursor.fetchone()
            if not old_row:
                raise ServiceError(f"Препарат ID={medicine_id} не найден.")

            old_data = {
                "category_id": old_row[0],
                "name": old_row[1],
                "international_name": old_row[2],
                "dosage_form": old_row[3],
                "prescription_required": bool(old_row[4]),
            }

            cursor.execute(
                """
                UPDATE dbo.Medicines
                SET category_id = ?, name = ?, international_name = ?, dosage_form = ?, prescription_required = ?
                WHERE medicine_id = ?;
                """,
                (category_id, name.strip(), international_name, dosage_form, 1 if prescription_required else 0, medicine_id),
            )

        new_data = {
            "category_id": category_id,
            "name": name.strip(),
            "international_name": international_name,
            "dosage_form": dosage_form,
            "prescription_required": prescription_required,
        }

        log_event(
            category="DATA",
            event_code="MEDICINE_UPDATED",
            level="INFO",
            result="SUCCESS",
            user=caller,
            message=f"Обновлен препарат: {name} (ID={medicine_id})",
            details={"medicine_id": medicine_id, "old": old_data, "new": new_data},
        )

    @classmethod
    def delete_medicine(cls, caller: UserSession, medicine_id: int) -> None:
        cls._assert_pharmacist_or_admin(caller)
        from app.services.event_log_service import log_event

        with get_cursor() as cursor:
            cursor.execute("SELECT name FROM dbo.Medicines WHERE medicine_id = ?", (medicine_id,))
            row = cursor.fetchone()
            if not row:
                raise ServiceError(f"Препарат ID={medicine_id} не найден.")
            name = row[0]

            cursor.execute("DELETE FROM dbo.Medicines WHERE medicine_id = ?", (medicine_id,))

        log_event(
            category="DATA",
            event_code="MEDICINE_DELETED",
            level="WARNING",
            result="SUCCESS",
            user=caller,
            message=f"Удален препарат: {name} (ID={medicine_id})",
            details={"medicine_id": medicine_id, "name": name},
        )

    @classmethod
    def create_supplier(cls, caller: UserSession, name: str, phone: str | None = None, email: str | None = None, address: str | None = None) -> int:
        cls._assert_pharmacist_or_admin(caller)
        from app.services.event_log_service import log_event

        with get_cursor() as cursor:
            cursor.execute(
                "INSERT INTO dbo.Suppliers (name, contact_phone, email, address) OUTPUT INSERTED.supplier_id VALUES (?, ?, ?, ?);",
                (name.strip(), phone, email, address),
            )
            sup_id = cursor.fetchone()[0]

        log_event(
            category="DATA",
            event_code="SUPPLIER_CREATED",
            level="INFO",
            result="SUCCESS",
            user=caller,
            message=f"Добавлен поставщик: {name} (ID={sup_id})",
            details={"supplier_id": sup_id, "name": name, "phone": phone, "email": email},
        )
        return sup_id

    @classmethod
    def update_supplier(cls, caller: UserSession, supplier_id: int, name: str, phone: str | None = None, email: str | None = None, address: str | None = None) -> None:
        cls._assert_pharmacist_or_admin(caller)
        from app.services.event_log_service import log_event

        with get_cursor() as cursor:
            cursor.execute("SELECT name, contact_phone, email, address FROM dbo.Suppliers WHERE supplier_id = ?", (supplier_id,))
            row = cursor.fetchone()
            if not row:
                raise ServiceError(f"Поставщик ID={supplier_id} не найден.")
            old_data = {"name": row[0], "phone": row[1], "email": row[2], "address": row[3]}

            cursor.execute(
                "UPDATE dbo.Suppliers SET name = ?, contact_phone = ?, email = ?, address = ? WHERE supplier_id = ?",
                (name.strip(), phone, email, address, supplier_id),
            )

        new_data = {"name": name.strip(), "phone": phone, "email": email, "address": address}
        log_event(
            category="DATA",
            event_code="SUPPLIER_UPDATED",
            level="INFO",
            result="SUCCESS",
            user=caller,
            message=f"Обновлен поставщик: {name} (ID={supplier_id})",
            details={"supplier_id": supplier_id, "old": old_data, "new": new_data},
        )

    @classmethod
    def delete_supplier(cls, caller: UserSession, supplier_id: int) -> None:
        cls._assert_pharmacist_or_admin(caller)
        from app.services.event_log_service import log_event

        with get_cursor() as cursor:
            cursor.execute("SELECT name FROM dbo.Suppliers WHERE supplier_id = ?", (supplier_id,))
            row = cursor.fetchone()
            name = row[0] if row else "Unknown"
            cursor.execute("DELETE FROM dbo.Suppliers WHERE supplier_id = ?", (supplier_id,))

        log_event(
            category="DATA",
            event_code="SUPPLIER_DELETED",
            level="WARNING",
            result="SUCCESS",
            user=caller,
            message=f"Удален поставщик: {name} (ID={supplier_id})",
            details={"supplier_id": supplier_id, "name": name},
        )

    @classmethod
    def create_customer(cls, caller: UserSession, full_name: str, phone: str | None = None, discount_rate: float = 0.0) -> int:
        cls._assert_pharmacist_or_admin(caller)
        from app.services.event_log_service import log_event

        with get_cursor() as cursor:
            cursor.execute(
                "INSERT INTO dbo.Customers (full_name, phone, discount_rate) OUTPUT INSERTED.customer_id VALUES (?, ?, ?);",
                (full_name.strip(), phone, discount_rate),
            )
            cust_id = cursor.fetchone()[0]

        log_event(
            category="DATA",
            event_code="CUSTOMER_CREATED",
            level="INFO",
            result="SUCCESS",
            user=caller,
            message=f"Зарегистрирован покупатель: {full_name} (ID={cust_id})",
            details={"customer_id": cust_id, "full_name": full_name, "discount_rate": discount_rate},
        )
        return cust_id

    @classmethod
    def update_customer(cls, caller: UserSession, customer_id: int, full_name: str, phone: str | None = None, discount_rate: float = 0.0) -> None:
        cls._assert_pharmacist_or_admin(caller)
        from app.services.event_log_service import log_event

        with get_cursor() as cursor:
            cursor.execute("SELECT full_name, phone, discount_rate FROM dbo.Customers WHERE customer_id = ?", (customer_id,))
            row = cursor.fetchone()
            if not row:
                raise ServiceError(f"Покупатель ID={customer_id} не найден.")
            old_data = {"full_name": row[0], "phone": row[1], "discount_rate": float(row[2])}

            cursor.execute(
                "UPDATE dbo.Customers SET full_name = ?, phone = ?, discount_rate = ? WHERE customer_id = ?",
                (full_name.strip(), phone, discount_rate, customer_id),
            )

        new_data = {"full_name": full_name.strip(), "phone": phone, "discount_rate": discount_rate}
        log_event(
            category="DATA",
            event_code="CUSTOMER_UPDATED",
            level="INFO",
            result="SUCCESS",
            user=caller,
            message=f"Обновлен покупатель: {full_name} (ID={customer_id})",
            details={"customer_id": customer_id, "old": old_data, "new": new_data},
        )

    @classmethod
    def delete_customer(cls, caller: UserSession, customer_id: int) -> None:
        cls._assert_pharmacist_or_admin(caller)
        from app.services.event_log_service import log_event

        with get_cursor() as cursor:
            cursor.execute("SELECT full_name FROM dbo.Customers WHERE customer_id = ?", (customer_id,))
            row = cursor.fetchone()
            name = row[0] if row else "Unknown"
            cursor.execute("DELETE FROM dbo.Customers WHERE customer_id = ?", (customer_id,))

        log_event(
            category="DATA",
            event_code="CUSTOMER_DELETED",
            level="WARNING",
            result="SUCCESS",
            user=caller,
            message=f"Удален покупатель: {name} (ID={customer_id})",
            details={"customer_id": customer_id, "name": name},
        )
