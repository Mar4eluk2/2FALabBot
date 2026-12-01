-- ============================================================================
-- Скрипт 07: Удаление таблицы ConfidentialFiles (лабораторная № 3)
-- Идемпотентный скрипт
-- ВНИМАНИЕ: Не выполнять на сервере без явного подтверждения администратора!
-- ============================================================================

USE [PharmacyAuthDB];
GO

IF OBJECT_ID(N'dbo.ConfidentialFiles', N'U') IS NOT NULL
BEGIN
    PRINT 'Удаление таблицы dbo.ConfidentialFiles...';
    DROP TABLE dbo.ConfidentialFiles;
    PRINT 'Таблица dbo.ConfidentialFiles успешно удалена.';
END
ELSE
BEGIN
    PRINT 'Таблица dbo.ConfidentialFiles не существует (уже удалена или не создавалась).';
END
GO

