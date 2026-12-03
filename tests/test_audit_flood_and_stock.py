"""Сжатие SQL-аудита и проверка операций с партиями."""

from contextlib import closing, contextmanager
from datetime import date, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pyodbc

from app.config import config
from app.services import UserSession, pharmacy_service, sql_audit
from app.ui.tabs.pharmacist_tab import PharmacistTab


def audit_row(action, client, *, offset=100, who="operator", name="Users", allowed=True, second=15, digest=b"query"):
    return ("file", offset, 1, datetime(2026, 12, 2, 10, 0, second), action, allowed,
            who, "dbo", name, "host", client, digest)


def test_all_native_events_from_the_application_are_suppressed():
    assert sql_audit._audit_event(audit_row("SL", "PharmacyIS"), 0) is None
    assert sql_audit._audit_event(audit_row("UP", "PharmacyIS", name="LoginChallenges"), 0) is None
    assert sql_audit._audit_event(audit_row("DL", "PharmacyIS.EventArchive"), 0) is None
    assert sql_audit._audit_event(audit_row("UP", " PharmacyIS ", name="StockBatches"), 0) is None
    assert sql_audit._audit_event(audit_row("SL", "PharmacyIS", allowed=False), 0) is None
    denied = sql_audit._audit_event(audit_row("SL", "SQL Server Management Studio", allowed=False), 0)
    assert denied[4] == "FAILURE"
    assert "Доступ запрещён" in denied[7]


def test_ssms_reads_group_across_batches_but_distinct_queries_and_writes_remain():
    ssms = "SQL Server Management Studio"
    first = sql_audit._audit_event(audit_row("SL", ssms), 0)
    repeat = sql_audit._audit_event(audit_row("SL", ssms, offset=200, second=59), 6)
    assert first[0] == repeat[0]
    assert "Чтение данных: Учётные записи. Клиент: SSMS" == first[7]
    for row in (audit_row("SL", ssms, who="other"), audit_row("SL", ssms, digest=b"different")):
        assert sql_audit._audit_event(row, 0)[0] != first[0]
    changes = [sql_audit._audit_event(audit_row("UP", ssms, offset=offset), 0) for offset in (100, 200)]
    assert changes[0][0] != changes[1][0]
    assert changes[0][7] == "Изменение записей: Учётные записи. Клиент: SSMS"


def test_checkpoint_advances_on_a_batch_containing_only_noise(monkeypatch):
    row = audit_row("SL", "PharmacyIS", offset=500)
    cursor = Mock()
    cursor.execute.return_value = cursor
    cursor.fetchval.side_effect = ["C:\\Audit", 0]
    cursor.fetchone.return_value = None
    cursor.fetchall.return_value = [row]
    connection = Mock()
    connection.cursor.return_value = cursor
    monkeypatch.setattr(sql_audit.pyodbc, "connect", Mock(return_value=connection))

    assert sql_audit.import_sql_audit() == 1
    commands = [call.args for call in cursor.execute.call_args_list]
    assert not any("INSERT dbo.EventLog" in args[0] for args in commands)
    checkpoint = next(args for args in commands if "UPDATE dbo.SqlAuditCheckpoint" in args[0])
    assert checkpoint[1:4] == ("file", 500, 1)
    connection.commit.assert_called_once()


def test_expiry_check_displays_empty_state_and_found_batch(monkeypatch, pharmacist_session):
    tab = SimpleNamespace(tree_expired=Mock(), lbl_expired=Mock(), session=pharmacist_session)
    tab.tree_expired.get_children.return_value = ["previous"]
    reading = Mock(side_effect=[[], [{"days_until_expiry": 0, "batch_id": 1, "batch_number": "test",
                                     "medicine_name": "test", "supplier_name": "test", "quantity": 2,
                                     "unit_price": 3, "manufacture_date": date(2026, 1, 1),
                                     "expiry_date": date(2026, 12, 2)}]])
    monkeypatch.setattr(pharmacy_service.PharmacyService, "get_expired_batches", reading)
    PharmacistTab.refresh_expired(tab)
    assert "Нет просроченных" in tab.lbl_expired.configure.call_args.kwargs["text"]
    tab.tree_expired.insert.assert_not_called()
    PharmacistTab.refresh_expired(tab)
    assert "Найдено партий: 1" in tab.lbl_expired.configure.call_args.kwargs["text"]
    assert tab.tree_expired.insert.call_args.kwargs["values"][-1] == "Истекает сегодня"


def test_restock_and_sale_write_business_events_and_check_expiry(sql_server, monkeypatch):
    with closing(pyodbc.connect(config.get_odbc_connection_string(application_name="PharmacyIS"), timeout=5)) as connection:
        cursor = connection.cursor()
        ids = cursor.execute("""
            SELECT (SELECT TOP (1) user_id FROM dbo.Users u JOIN dbo.Roles r ON r.role_id=u.role_id
                    WHERE u.status='approved' AND r.role_name IN ('admin', 'pharmacist') ORDER BY u.user_id),
                   (SELECT MIN(medicine_id) FROM dbo.Medicines), (SELECT MIN(supplier_id) FROM dbo.Suppliers),
                   CAST(SYSUTCDATETIME() AS date);
        """).fetchone()
        actor, medicine, supplier, today = ids
        assert actor and medicine and supplier
        user = UserSession(actor, "Test", "test", "pharmacist", "approved")

        @contextmanager
        def use_transaction():
            yield cursor

        monkeypatch.setattr(pharmacy_service, "get_cursor", use_transaction)
        try:
            batch = pharmacy_service.PharmacyService.restock_batch(
                user, medicine, supplier, "TEST-" + uuid4().hex, 5, 2.50,
                today - timedelta(days=30), today + timedelta(days=7),
            )
            sale = pharmacy_service.PharmacyService.process_sale(user, batch, 2)
            remaining = cursor.execute("SELECT quantity FROM dbo.StockBatches WHERE batch_id=?", batch).fetchval()
            assert remaining == 3
            assert cursor.execute("SELECT quantity FROM dbo.SaleItems WHERE sale_id=?", sale).fetchval() == 2
            entries = cursor.execute("""
                SELECT event_code, level, result FROM dbo.EventLog
                WHERE (event_code='STOCK_RESTOCKED' AND message LIKE ?)
                   OR (event_code='SALE_COMPLETED' AND message LIKE ?);
            """, (f"Приход партии #{batch} (%", f"Продажа #{sale},%")).fetchall()
            assert {tuple(row) for row in entries} == {
                ("STOCK_RESTOCKED", "INFO", "SUCCESS"), ("SALE_COMPLETED", "INFO", "SUCCESS"),
            }
            found = {row["batch_id"]: row for row in pharmacy_service.PharmacyService.get_expired_batches(user)}
            assert found[batch]["days_until_expiry"] == 7
            cursor.execute("UPDATE dbo.StockBatches SET quantity=0 WHERE batch_id=?", batch)
            assert batch not in {row["batch_id"] for row in pharmacy_service.PharmacyService.get_expired_batches(user)}
        finally:
            connection.rollback()
