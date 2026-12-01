﻿-- ============================================================================
-- Скрипт 01: Создание базы данных PharmacyAuthDB
-- Идемпотентный скрипт
-- ============================================================================

IF NOT EXISTS (SELECT name FROM sys.databases WHERE name = N'PharmacyAuthDB')
BEGIN
    PRINT 'Создание базы данных PharmacyAuthDB...';
    CREATE DATABASE [PharmacyAuthDB];
END
ELSE
BEGIN
    PRINT 'База данных PharmacyAuthDB уже существует.';
END
GO

USE [PharmacyAuthDB];
GO

PRINT 'База данных PharmacyAuthDB готова к использованию.';
GO
