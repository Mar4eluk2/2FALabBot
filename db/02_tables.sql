﻿-- ============================================================================
-- Скрипт 02: Создание таблиц предметной области и безопасности
-- Идемпотентный скрипт
-- ============================================================================

USE [PharmacyAuthDB];
GO

-- 1. Роли пользователей
IF OBJECT_ID(N'dbo.Roles', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.Roles (
        role_id INT IDENTITY(1,1) PRIMARY KEY,
        role_name NVARCHAR(50) NOT NULL UNIQUE,
        description NVARCHAR(255) NULL
    );
    PRINT 'Таблица Roles создана.';
END
GO

-- 2. Пользователи системы
IF OBJECT_ID(N'dbo.Users', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.Users (
        user_id INT IDENTITY(1,1) PRIMARY KEY,
        full_name NVARCHAR(255) NOT NULL,
        login NVARCHAR(100) NOT NULL CONSTRAINT UQ_Users_Login UNIQUE,
        password_hash NVARCHAR(255) NOT NULL,
        role_id INT NOT NULL CONSTRAINT FK_Users_Roles FOREIGN KEY REFERENCES dbo.Roles(role_id),
        status NVARCHAR(20) NOT NULL CONSTRAINT CK_Users_Status CHECK (status IN ('pending', 'approved', 'rejected', 'blocked')),
        telegram_chat_id BIGINT NULL,
        google_email NVARCHAR(255) NULL,
        failed_attempts INT NOT NULL CONSTRAINT DF_Users_FailedAttempts DEFAULT (0),
        locked_until DATETIME2 NULL,
        created_at DATETIME2 NOT NULL CONSTRAINT DF_Users_CreatedAt DEFAULT (SYSUTCDATETIME()),
        updated_at DATETIME2 NOT NULL CONSTRAINT DF_Users_UpdatedAt DEFAULT (SYSUTCDATETIME())
    );
    CREATE INDEX IX_Users_Login ON dbo.Users(login);
    CREATE INDEX IX_Users_TelegramChatId ON dbo.Users(telegram_chat_id);
    CREATE UNIQUE NONCLUSTERED INDEX UQ_Users_GoogleEmail ON dbo.Users(google_email) WHERE google_email IS NOT NULL;
    PRINT 'Таблица Users создана.';
END
GO

-- 3. Одноразовые коды привязки Telegram (8 символов, TTL 10 минут)
IF OBJECT_ID(N'dbo.TelegramLinkCodes', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.TelegramLinkCodes (
        code_id INT IDENTITY(1,1) PRIMARY KEY,
        user_id INT NOT NULL CONSTRAINT FK_TelegramLinkCodes_Users FOREIGN KEY REFERENCES dbo.Users(user_id) ON DELETE CASCADE,
        code NVARCHAR(16) NOT NULL CONSTRAINT UQ_TelegramLinkCodes_Code UNIQUE,
        expires_at DATETIME2 NOT NULL,
        is_used BIT NOT NULL CONSTRAINT DF_TelegramLinkCodes_IsUsed DEFAULT (0),
        created_at DATETIME2 NOT NULL CONSTRAINT DF_TelegramLinkCodes_CreatedAt DEFAULT (SYSUTCDATETIME())
    );
    CREATE INDEX IX_TelegramLinkCodes_Code ON dbo.TelegramLinkCodes(code);
    PRINT 'Таблица TelegramLinkCodes создана.';
END
GO

-- 4. Запросы подтверждения 2FA в Telegram (TTL 2 минуты)
IF OBJECT_ID(N'dbo.LoginChallenges', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.LoginChallenges (
        challenge_id UNIQUEIDENTIFIER PRIMARY KEY DEFAULT NEWID(),
        user_id INT NOT NULL CONSTRAINT FK_LoginChallenges_Users FOREIGN KEY REFERENCES dbo.Users(user_id) ON DELETE CASCADE,
        status NVARCHAR(20) NOT NULL CONSTRAINT CK_LoginChallenges_Status CHECK (status IN ('pending', 'approved', 'denied', 'expired')),
        ip_address NVARCHAR(50) NULL,
        user_agent NVARCHAR(255) NULL,
        is_notified BIT NOT NULL CONSTRAINT DF_LoginChallenges_IsNotified DEFAULT (0),
        expires_at DATETIME2 NOT NULL,
        created_at DATETIME2 NOT NULL CONSTRAINT DF_LoginChallenges_CreatedAt DEFAULT (SYSUTCDATETIME()),
        resolved_at DATETIME2 NULL
    );
    CREATE INDEX IX_LoginChallenges_UserStatus ON dbo.LoginChallenges(user_id, status);
    CREATE INDEX IX_LoginChallenges_PendingNotified ON dbo.LoginChallenges(status, is_notified, expires_at);
    PRINT 'Таблица LoginChallenges создана.';
END
GO

-- 5. Одноразовые коды восстановления пароля и логина (TTL 5 минут)
IF OBJECT_ID(N'dbo.RecoveryCodes', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.RecoveryCodes (
        recovery_id INT IDENTITY(1,1) PRIMARY KEY,
        user_id INT NULL CONSTRAINT FK_RecoveryCodes_Users FOREIGN KEY REFERENCES dbo.Users(user_id) ON DELETE CASCADE,
        code_hash NVARCHAR(128) NOT NULL,
        code_plain NVARCHAR(32) NULL, -- Очищается в NULL сразу после отправки ботом в Telegram
        code_type NVARCHAR(20) NOT NULL CONSTRAINT CK_RecoveryCodes_Type CHECK (code_type IN ('password', 'login')),
        expires_at DATETIME2 NOT NULL,
        is_sent BIT NOT NULL CONSTRAINT DF_RecoveryCodes_IsSent DEFAULT (0),
        is_used BIT NOT NULL CONSTRAINT DF_RecoveryCodes_IsUsed DEFAULT (0),
        created_at DATETIME2 NOT NULL CONSTRAINT DF_RecoveryCodes_CreatedAt DEFAULT (SYSUTCDATETIME())
    );
    CREATE INDEX IX_RecoveryCodes_Lookup ON dbo.RecoveryCodes(user_id, code_type, is_used);
    CREATE INDEX IX_RecoveryCodes_PendingSend ON dbo.RecoveryCodes(is_sent, code_type);
    PRINT 'Таблица RecoveryCodes создана.';
END
GO

-- 6. Журнал аудита событий безопасности
IF OBJECT_ID(N'dbo.AuditLog', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.AuditLog (
        log_id BIGINT IDENTITY(1,1) PRIMARY KEY,
        event_time DATETIME2 NOT NULL CONSTRAINT DF_AuditLog_EventTime DEFAULT (SYSUTCDATETIME()),
        user_id INT NULL,
        user_login NVARCHAR(100) NULL,
        event_type NVARCHAR(50) NOT NULL,
        status NVARCHAR(20) NOT NULL,
        details NVARCHAR(MAX) NULL,
        ip_address NVARCHAR(50) NULL
    );
    CREATE INDEX IX_AuditLog_TimeType ON dbo.AuditLog(event_time DESC, event_type);
    PRINT 'Таблица AuditLog создана.';
END
GO

-- 7. Категории препаратов
IF OBJECT_ID(N'dbo.Categories', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.Categories (
        category_id INT IDENTITY(1,1) PRIMARY KEY,
        category_name NVARCHAR(100) NOT NULL CONSTRAINT UQ_Categories_Name UNIQUE,
        description NVARCHAR(255) NULL
    );
    PRINT 'Таблица Categories создана.';
END
GO

-- 8. Поставщики
IF OBJECT_ID(N'dbo.Suppliers', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.Suppliers (
        supplier_id INT IDENTITY(1,1) PRIMARY KEY,
        name NVARCHAR(150) NOT NULL,
        contact_phone NVARCHAR(50) NULL,
        email NVARCHAR(100) NULL,
        address NVARCHAR(255) NULL
    );
    PRINT 'Таблица Suppliers создана.';
END
GO

-- 9. Препараты (медикаменты)
IF OBJECT_ID(N'dbo.Medicines', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.Medicines (
        medicine_id INT IDENTITY(1,1) PRIMARY KEY,
        category_id INT NOT NULL CONSTRAINT FK_Medicines_Categories FOREIGN KEY REFERENCES dbo.Categories(category_id),
        name NVARCHAR(150) NOT NULL,
        international_name NVARCHAR(150) NULL,
        dosage_form NVARCHAR(100) NULL,
        prescription_required BIT NOT NULL CONSTRAINT DF_Medicines_Prescription DEFAULT (0),
        created_at DATETIME2 NOT NULL CONSTRAINT DF_Medicines_CreatedAt DEFAULT (SYSUTCDATETIME())
    );
    PRINT 'Таблица Medicines создана.';
END
GO

-- 10. Складские партии препаратов
IF OBJECT_ID(N'dbo.StockBatches', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.StockBatches (
        batch_id INT IDENTITY(1,1) PRIMARY KEY,
        medicine_id INT NOT NULL CONSTRAINT FK_StockBatches_Medicines FOREIGN KEY REFERENCES dbo.Medicines(medicine_id),
        supplier_id INT NOT NULL CONSTRAINT FK_StockBatches_Suppliers FOREIGN KEY REFERENCES dbo.Suppliers(supplier_id),
        batch_number NVARCHAR(50) NOT NULL,
        quantity INT NOT NULL CONSTRAINT CK_StockBatches_Quantity CHECK (quantity >= 0),
        unit_price DECIMAL(10, 2) NOT NULL CONSTRAINT CK_StockBatches_Price CHECK (unit_price > 0),
        manufacture_date DATE NOT NULL,
        expiry_date DATE NOT NULL,
        created_at DATETIME2 NOT NULL CONSTRAINT DF_StockBatches_CreatedAt DEFAULT (SYSUTCDATETIME()),
        CONSTRAINT CK_StockBatches_Dates CHECK (expiry_date > manufacture_date)
    );
    CREATE INDEX IX_StockBatches_Medicine ON dbo.StockBatches(medicine_id, quantity);
    PRINT 'Таблица StockBatches создана.';
END
GO

-- 11. Клиенты
IF OBJECT_ID(N'dbo.Customers', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.Customers (
        customer_id INT IDENTITY(1,1) PRIMARY KEY,
        full_name NVARCHAR(200) NOT NULL,
        phone NVARCHAR(50) NULL,
        discount_rate DECIMAL(5, 2) NOT NULL CONSTRAINT DF_Customers_Discount DEFAULT (0.00)
    );
    PRINT 'Таблица Customers создана.';
END
GO

-- 12. Продажи
IF OBJECT_ID(N'dbo.Sales', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.Sales (
        sale_id INT IDENTITY(1,1) PRIMARY KEY,
        sale_date DATETIME2 NOT NULL CONSTRAINT DF_Sales_Date DEFAULT (SYSUTCDATETIME()),
        customer_id INT NULL CONSTRAINT FK_Sales_Customers FOREIGN KEY REFERENCES dbo.Customers(customer_id),
        pharmacist_id INT NOT NULL CONSTRAINT FK_Sales_Pharmacist FOREIGN KEY REFERENCES dbo.Users(user_id),
        total_amount DECIMAL(12, 2) NOT NULL CONSTRAINT DF_Sales_Total DEFAULT (0.00)
    );
    PRINT 'Таблица Sales создана.';
END
GO

-- 13. Позиции продажи
IF OBJECT_ID(N'dbo.SaleItems', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.SaleItems (
        item_id INT IDENTITY(1,1) PRIMARY KEY,
        sale_id INT NOT NULL CONSTRAINT FK_SaleItems_Sales FOREIGN KEY REFERENCES dbo.Sales(sale_id) ON DELETE CASCADE,
        batch_id INT NOT NULL CONSTRAINT FK_SaleItems_StockBatches FOREIGN KEY REFERENCES dbo.StockBatches(batch_id),
        quantity INT NOT NULL CONSTRAINT CK_SaleItems_Quantity CHECK (quantity > 0),
        price_per_unit DECIMAL(10, 2) NOT NULL
    );
    PRINT 'Таблица SaleItems создана.';
END
GO

PRINT 'Скрипт 02_tables.sql выполнен успешно.';
GO
