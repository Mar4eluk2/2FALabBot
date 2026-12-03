"""
Тест круговой проверки (Roundtrip) сохранения и чтения кириллицы в MS SQL Server (Изменение 3).
Критерий готовности:
Тест-кейс вставляет строку «Парацетамол таблетки 500 мг, ООО «Фармация»» в таблицу
и читает её обратно через слой доступа к БД (pyodbc), строки совпадают посимвольно.
"""

from __future__ import annotations

import uuid
from app.db.connection import get_cursor


SAMPLE_CYRILLIC_TEXT = "Парацетамол таблетки 500 мг, ООО «Фармация»"


def test_cyrillic_roundtrip_query(sql_server):
    """Проверяет передачу и получение кириллических параметров Unicode в pyodbc."""
    with get_cursor(autocommit=True) as cursor:
        cursor.execute("SELECT CAST(? AS NVARCHAR(255)) AS test_val", (SAMPLE_CYRILLIC_TEXT,))
        row = cursor.fetchone()
        assert row is not None
        result = row[0]
        assert result == SAMPLE_CYRILLIC_TEXT, f"Посимвольное несовпадение: ожидалось '{SAMPLE_CYRILLIC_TEXT}', получено '{result}'"
        assert len(result) == len(SAMPLE_CYRILLIC_TEXT)
        for i, (expected_char, actual_char) in enumerate(zip(SAMPLE_CYRILLIC_TEXT, result)):
            assert expected_char == actual_char, f"Несовпадение символа на позиции {i}: {expected_char!r} != {actual_char!r}"


def test_cyrillic_roundtrip_table_insert_and_select(sql_server):
    """
    Круговая проверка на реальной таблице dbo.Categories:
    1. Вставка строки «Парацетамол таблетки 500 мг, ООО «Фармация»»;
    2. Чтение обратно через слой доступа к БД;
    3. Посимвольное совпадение;
    4. Очистка тестовой записи.
    """
    unique_cat_name = f"Тест_Кириллица_{uuid.uuid4().hex[:8]}"

    with get_cursor() as cursor:
        try:
            # 1. Вставка
            cursor.execute(
                """
                INSERT INTO dbo.Categories (category_name, description)
                OUTPUT INSERTED.category_id
                VALUES (?, ?);
                """,
                (unique_cat_name, SAMPLE_CYRILLIC_TEXT),
            )
            cat_id = cursor.fetchone()[0]

            # 2. Чтение
            cursor.execute(
                "SELECT description FROM dbo.Categories WHERE category_id = ?",
                (cat_id,),
            )
            row = cursor.fetchone()
            assert row is not None
            read_description = row[0]

            # 3. Посимвольное сравнение
            assert read_description == SAMPLE_CYRILLIC_TEXT, (
                f"Несовпадение строк: ожидалось '{SAMPLE_CYRILLIC_TEXT}', получено '{read_description}'"
            )
            assert len(read_description) == len(SAMPLE_CYRILLIC_TEXT)
            for idx, (exp_char, act_char) in enumerate(zip(SAMPLE_CYRILLIC_TEXT, read_description)):
                assert exp_char == act_char, f"Символ на индексе {idx} различается: {exp_char!r} vs {act_char!r}"

        finally:
            # 4. Удаление тестовой записи
            try:
                cursor.execute("DELETE FROM dbo.Categories WHERE category_name = ?", (unique_cat_name,))
            except Exception:
                pass
