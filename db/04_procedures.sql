-- ============================================================================
-- Скрипт 04: Хранимые процедуры
-- Идемпотентный скрипт
-- ============================================================================

USE [PharmacyAuthDB];
GO

-- SQL Server сохраняет эти настройки при CREATE/ALTER каждой процедуры.
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;
GO

-- 1. Процедура проведения продажи медикамента
CREATE OR ALTER PROCEDURE dbo.sp_ProcessSale
    @pharmacist_id INT,
    @customer_id INT = NULL,
    @batch_id INT,
    @quantity INT,
    @sale_id INT OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    DECLARE @available_qty INT;
    DECLARE @unit_price DECIMAL(10, 2);
    DECLARE @expiry_date DATE;
    DECLARE @medicine_name NVARCHAR(150);

    -- Проверка прав: фармацевт должен быть активен и одобрен
    IF NOT EXISTS (
        SELECT 1 FROM dbo.Users u
        JOIN dbo.Roles r ON u.role_id = r.role_id
        WHERE u.user_id = @pharmacist_id 
          AND u.status = N'approved' 
          AND r.role_name IN (N'pharmacist', N'admin')
    )
    BEGIN
        RAISERROR(N'Пользователь не имеет прав на проведение продажи или не активен.', 16, 1);
        RETURN;
    END

    -- Проверка входного количества
    IF @quantity <= 0
    BEGIN
        RAISERROR(N'Количество для продажи должно быть больше 0.', 16, 1);
        RETURN;
    END

    BEGIN TRANSACTION;

    BEGIN TRY
        -- Блокировка строки партии для исключения состояния гонки (Race Condition)
        SELECT 
            @available_qty = b.quantity,
            @unit_price = b.unit_price,
            @expiry_date = b.expiry_date,
            @medicine_name = m.name
        FROM dbo.StockBatches b WITH (UPDLOCK, ROWLOCK)
        JOIN dbo.Medicines m ON b.medicine_id = m.medicine_id
        WHERE b.batch_id = @batch_id;

        IF @available_qty IS NULL
        BEGIN
            RAISERROR(N'Партия с ID %d не найдена.', 16, 1, @batch_id);
        END

        IF @expiry_date < CAST(SYSUTCDATETIME() AS DATE)
        BEGIN
            RAISERROR(N'Срок годности партии препарата истек (%s). Продажа запрещена!', 16, 1, @medicine_name);
        END

        IF @available_qty < @quantity
        BEGIN
            RAISERROR(N'Недостаточно товара на складе. Доступно: %d, запрошено: %d.', 16, 1, @available_qty, @quantity);
        END

        -- Создание заголовка продажи
        INSERT INTO dbo.Sales (customer_id, pharmacist_id, total_amount)
        VALUES (@customer_id, @pharmacist_id, 0.00);

        SET @sale_id = SCOPE_IDENTITY();

        -- Добавление позиции продажи
        INSERT INTO dbo.SaleItems (sale_id, batch_id, quantity, price_per_unit)
        VALUES (@sale_id, @batch_id, @quantity, @unit_price);

        -- Списание остатка с партии
        UPDATE dbo.StockBatches
        SET quantity = quantity - @quantity
        WHERE batch_id = @batch_id;

        -- Расчет и обновление итоговой суммы через функцию dbo.fn_GetSaleTotal
        DECLARE @calculated_total DECIMAL(12, 2);
        SET @calculated_total = dbo.fn_GetSaleTotal(@sale_id);

        UPDATE dbo.Sales
        SET total_amount = @calculated_total
        WHERE sale_id = @sale_id;

        INSERT INTO dbo.EventLog (user_id, actor_login, category, level, event_code, result, message)
        VALUES (
            @pharmacist_id,
            (SELECT login FROM dbo.Users WHERE user_id=@pharmacist_id),
            N'DATA',
            N'INFO',
            N'SALE_COMPLETED',
            N'SUCCESS',
            LEFT(CONCAT(N'Продажа #', @sale_id, N', препарат: ', @medicine_name, N', кол-во: ', @quantity, N', сумма: ', @calculated_total), 500)
        );

        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT > 0
            ROLLBACK TRANSACTION;

        DECLARE @err_msg NVARCHAR(4000) = ERROR_MESSAGE();
        RAISERROR(@err_msg, 16, 1);
    END CATCH
END;
GO

-- 2. Процедура пополнения склада новой партией препарата
CREATE OR ALTER PROCEDURE dbo.sp_RestockMedicine
    @medicine_id INT,
    @supplier_id INT,
    @batch_number NVARCHAR(50),
    @quantity INT,
    @unit_price DECIMAL(10, 2),
    @manufacture_date DATE,
    @expiry_date DATE,
    @performed_by INT,
    @batch_id INT OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    IF @quantity <= 0
    BEGIN
        RAISERROR(N'Количество для прихода должно быть больше нуля.', 16, 1);
        RETURN;
    END

    IF @unit_price <= 0
    BEGIN
        RAISERROR(N'Цена партии должна быть больше нуля.', 16, 1);
        RETURN;
    END

    IF @expiry_date <= @manufacture_date
    BEGIN
        RAISERROR(N'Дата окончания срока годности должна быть позже даты производства.', 16, 1);
        RETURN;
    END

    IF NOT EXISTS (SELECT 1 FROM dbo.Medicines WHERE medicine_id = @medicine_id)
    BEGIN
        RAISERROR(N'Препарат с ID %d не существует.', 16, 1, @medicine_id);
        RETURN;
    END

    IF NOT EXISTS (SELECT 1 FROM dbo.Suppliers WHERE supplier_id = @supplier_id)
    BEGIN
        RAISERROR(N'Поставщик с ID %d не существует.', 16, 1, @supplier_id);
        RETURN;
    END

    BEGIN TRANSACTION;
    BEGIN TRY
        INSERT INTO dbo.StockBatches (medicine_id, supplier_id, batch_number, quantity, unit_price, manufacture_date, expiry_date)
        VALUES (@medicine_id, @supplier_id, @batch_number, @quantity, @unit_price, @manufacture_date, @expiry_date);

        SET @batch_id = SCOPE_IDENTITY();

        INSERT INTO dbo.EventLog (user_id, actor_login, category, level, event_code, result, message)
        VALUES (
            @performed_by,
            (SELECT login FROM dbo.Users WHERE user_id=@performed_by),
            N'DATA',
            N'INFO',
            N'STOCK_RESTOCKED',
            N'SUCCESS',
            CONCAT(N'Приход партии #', @batch_id, N' (№ ', @batch_number, N'), препарат ID: ', @medicine_id, N', кол-во: ', @quantity)
        );
        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF XACT_STATE() <> 0
            ROLLBACK TRANSACTION;
        THROW;
    END CATCH;
END;
GO

-- 3. Процедура одобрения / модерации регистрации пользователя администратором
CREATE OR ALTER PROCEDURE dbo.sp_ApproveUser
    @admin_user_id INT,
    @target_user_id INT,
    @new_status NVARCHAR(20),
    @new_role_id INT = NULL
AS
BEGIN
    SET NOCOUNT ON;

    -- Проверка, что вызывающий пользователь является администратором
    IF NOT EXISTS (
        SELECT 1 FROM dbo.Users u
        JOIN dbo.Roles r ON u.role_id = r.role_id
        WHERE u.user_id = @admin_user_id AND r.role_name = N'admin' AND u.status = N'approved'
    )
    BEGIN
        RAISERROR(N'Действие разрешено только активным администраторам системы.', 16, 1);
        RETURN;
    END

    IF @new_status NOT IN (N'pending', N'approved', N'rejected', N'blocked')
    BEGIN
        RAISERROR(N'Недопустимый статус пользователя: %s.', 16, 1, @new_status);
        RETURN;
    END

    IF NOT EXISTS (SELECT 1 FROM dbo.Users WHERE user_id = @target_user_id)
    BEGIN
        RAISERROR(N'Пользователь с ID %d не найден.', 16, 1, @target_user_id);
        RETURN;
    END

    DECLARE @old_status NVARCHAR(20);
    SELECT @old_status = status
    FROM dbo.Users
    WHERE user_id = @target_user_id;

    UPDATE dbo.Users
    SET status = @new_status,
        role_id = ISNULL(@new_role_id, role_id),
        failed_attempts = CASE WHEN @new_status = N'approved' THEN 0 ELSE failed_attempts END,
        locked_until = CASE WHEN @new_status = N'approved' THEN NULL ELSE locked_until END,
        updated_at = SYSUTCDATETIME()
    WHERE user_id = @target_user_id;

    INSERT INTO dbo.EventLog (user_id, actor_login, category, level, event_code, result, message, details)
    VALUES (
        @admin_user_id,
        (SELECT login FROM dbo.Users WHERE user_id=@admin_user_id),
        N'ACCESS',
        N'INFO',
        CASE @new_status WHEN N'approved' THEN N'REGISTER_APPROVED'
                         WHEN N'rejected' THEN N'REGISTER_REJECTED'
                         ELSE N'USER_STATUS_CHANGED' END,
        N'SUCCESS',
        N'Администратор изменил статус учётной записи.',
        (SELECT @target_user_id AS target_user_id, @old_status AS old_status, @new_status AS new_status,
                @new_role_id AS new_role_id FOR JSON PATH, WITHOUT_ARRAY_WRAPPER)
    );
END;
GO

PRINT 'Скрипт 04_procedures.sql выполнен успешно.';
GO
