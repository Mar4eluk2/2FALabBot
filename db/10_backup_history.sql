-- ============================================================================
-- Скрипт 10: История резервного копирования базы данных (BackupHistory)
-- Идемпотентный скрипт
-- ============================================================================

USE [PharmacyAuthDB];
GO

IF OBJECT_ID(N'dbo.BackupHistory', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.BackupHistory (
        backup_id INT IDENTITY(1,1) CONSTRAINT PK_BackupHistory PRIMARY KEY,
        backup_time DATETIME2(3) NOT NULL CONSTRAINT DF_BackupHistory_Time DEFAULT (SYSUTCDATETIME()),
        backup_type NVARCHAR(20) NOT NULL CONSTRAINT CK_BackupHistory_Type 
            CHECK (backup_type IN ('MANUAL', 'PRE_RESTORE', 'AUTOMATIC')),
        file_name NVARCHAR(260) NOT NULL,
        file_path NVARCHAR(500) NOT NULL,
        file_size_bytes BIGINT NULL,
        created_by INT NULL CONSTRAINT FK_BackupHistory_Users REFERENCES dbo.Users(user_id) ON DELETE SET NULL,
        creator_login NVARCHAR(100) NULL,
        status NVARCHAR(20) NOT NULL CONSTRAINT CK_BackupHistory_Status 
            CHECK (status IN ('SUCCESS', 'FAILED', 'VERIFIED')),
        checksum_verified BIT NOT NULL CONSTRAINT DF_BackupHistory_Verified DEFAULT (0),
        details NVARCHAR(MAX) NULL
    );

    CREATE INDEX IX_BackupHistory_Time ON dbo.BackupHistory(backup_time DESC);

    PRINT N'Таблица dbo.BackupHistory и индексы успешно созданы.';
END
ELSE
BEGIN
    PRINT N'Таблица dbo.BackupHistory уже существует.';
END
GO

-- Разграничение прав: только администраторы имеют доступ к резервным копиям
GRANT SELECT, INSERT, UPDATE ON dbo.BackupHistory TO pharmacy_admin_role;
DENY SELECT, INSERT, UPDATE, DELETE ON dbo.BackupHistory TO pharmacy_pharmacist_role;
DENY SELECT, INSERT, UPDATE, DELETE ON dbo.BackupHistory TO pharmacy_reader_role;
GO

PRINT N'Права доступа для dbo.BackupHistory применены.';
GO
