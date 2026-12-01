-- ============================================================================
-- Скрипт 11: Замена UNIQUE constraint UQ_Users_GoogleEmail на фильтрованный
-- уникальный индекс (допускает множество NULL, гарантирует уникальность не-NULL)
-- Идемпотентный скрипт
-- ============================================================================

USE [PharmacyAuthDB];
GO

IF EXISTS (
    SELECT 1 FROM sys.key_constraints
    WHERE name = N'UQ_Users_GoogleEmail' AND parent_object_id = OBJECT_ID(N'dbo.Users')
)
BEGIN
    ALTER TABLE dbo.Users DROP CONSTRAINT UQ_Users_GoogleEmail;
    PRINT N'Старое ограничение UQ_Users_GoogleEmail удалено.';
END
GO

IF NOT EXISTS (
    SELECT 1 FROM sys.indexes
    WHERE name = N'UQ_Users_GoogleEmail' AND object_id = OBJECT_ID(N'dbo.Users')
)
BEGIN
    CREATE UNIQUE NONCLUSTERED INDEX UQ_Users_GoogleEmail
    ON dbo.Users(google_email)
    WHERE google_email IS NOT NULL;
    PRINT N'Создан фильтрованный уникальный индекс UQ_Users_GoogleEmail (WHERE google_email IS NOT NULL).';
END
GO
