﻿-- ============================================================================
-- Скрипт 03: Скалярные и табличные функции
-- Идемпотентный скрипт
-- ============================================================================

USE [PharmacyAuthDB];
GO

-- SQL Server сохраняет эти настройки при CREATE/ALTER каждой функции.
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;
GO

-- 1. Скалярная функция: Текущий остаток препарата на складе
-- Учитывает только активные непросроченные партии
CREATE OR ALTER FUNCTION dbo.fn_GetMedicineStock (@medicine_id INT)
RETURNS INT
AS
BEGIN
    DECLARE @total_stock INT;

    SELECT @total_stock = ISNULL(SUM(quantity), 0)
    FROM dbo.StockBatches
    WHERE medicine_id = @medicine_id
      AND quantity > 0
      AND expiry_date >= CAST(SYSUTCDATETIME() AS DATE);

    RETURN ISNULL(@total_stock, 0);
END;
GO

-- 2. Скалярная функция: Итоговая сумма продажи по ее позициям с учетом скидки клиента
CREATE OR ALTER FUNCTION dbo.fn_GetSaleTotal (@sale_id INT)
RETURNS DECIMAL(12, 2)
AS
BEGIN
    DECLARE @items_total DECIMAL(12, 2);
    DECLARE @discount_rate DECIMAL(5, 2);
    DECLARE @final_amount DECIMAL(12, 2);

    -- Сумма позиций
    SELECT @items_total = ISNULL(SUM(quantity * price_per_unit), 0.00)
    FROM dbo.SaleItems
    WHERE sale_id = @sale_id;

    -- Скидка клиента
    SELECT @discount_rate = ISNULL(c.discount_rate, 0.00)
    FROM dbo.Sales s
    LEFT JOIN dbo.Customers c ON s.customer_id = c.customer_id
    WHERE s.sale_id = @sale_id;

    SET @discount_rate = ISNULL(@discount_rate, 0.00);
    SET @final_amount = @items_total * (1.00 - (@discount_rate / 100.00));

    RETURN ROUND(@final_amount, 2);
END;
GO

-- 3. Табличная функция: Просроченные или близкие к просрочке партии
CREATE OR ALTER FUNCTION dbo.fn_GetExpiredBatches (@check_date DATE = NULL)
RETURNS TABLE
AS
RETURN (
    SELECT 
        b.batch_id,
        b.batch_number,
        m.name AS medicine_name,
        s.name AS supplier_name,
        b.quantity,
        b.unit_price,
        b.manufacture_date,
        b.expiry_date,
        DATEDIFF(day, ISNULL(@check_date, CAST(SYSUTCDATETIME() AS DATE)), b.expiry_date) AS days_until_expiry
    FROM dbo.StockBatches b
    JOIN dbo.Medicines m ON b.medicine_id = m.medicine_id
    JOIN dbo.Suppliers s ON b.supplier_id = s.supplier_id
    WHERE b.expiry_date <= ISNULL(@check_date, CAST(SYSUTCDATETIME() AS DATE))
       OR (b.quantity > 0 AND DATEDIFF(day, ISNULL(@check_date, CAST(SYSUTCDATETIME() AS DATE)), b.expiry_date) <= 30)
);
GO

-- 4. Скалярная функция: Проверка, заблокирован ли аккаунт
CREATE OR ALTER FUNCTION dbo.fn_IsAccountLocked (@user_id INT)
RETURNS BIT
AS
BEGIN
    DECLARE @locked_until DATETIME2;
    DECLARE @status NVARCHAR(20);

    SELECT @locked_until = locked_until, @status = status
    FROM dbo.Users
    WHERE user_id = @user_id;

    IF @status = N'blocked'
        RETURN 1;

    IF @locked_until IS NOT NULL AND @locked_until > SYSUTCDATETIME()
        RETURN 1;

    RETURN 0;
END;
GO

PRINT 'Скрипт 03_functions.sql выполнен успешно.';
GO
