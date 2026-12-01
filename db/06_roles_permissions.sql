﻿-- ============================================================================
-- Скрипт 06: Представление и разграничение прав на уровне СУБД (RBAC)
-- Идемпотентный скрипт
-- ============================================================================

USE [PharmacyAuthDB];
GO

-- 1. Представление для безопасного просмотра учетных записей (без паролей, токенов и привязок)
CREATE OR ALTER VIEW dbo.v_user_accounts AS
SELECT 
    u.user_id,
    u.full_name,
    u.login,
    r.role_name,
    u.status,
    u.created_at
FROM dbo.Users u
JOIN dbo.Roles r ON u.role_id = r.role_id;
GO

PRINT 'Представление dbo.v_user_accounts создано/обновлено.';
GO

-- 2. Создание ролей базы данных
IF DATABASE_PRINCIPAL_ID('pharmacy_reader_role') IS NULL
BEGIN
    CREATE ROLE pharmacy_reader_role;
    PRINT 'Роль БД pharmacy_reader_role создана.';
END
GO

IF DATABASE_PRINCIPAL_ID('pharmacy_pharmacist_role') IS NULL
BEGIN
    CREATE ROLE pharmacy_pharmacist_role;
    PRINT 'Роль БД pharmacy_pharmacist_role создана.';
END
GO

IF DATABASE_PRINCIPAL_ID('pharmacy_admin_role') IS NULL
BEGIN
    CREATE ROLE pharmacy_admin_role;
    PRINT 'Роль БД pharmacy_admin_role создана.';
END
GO

-- 3. Назначение прав роли Reader (только просмотр несекретного view)
GRANT SELECT ON dbo.v_user_accounts TO pharmacy_reader_role;

-- Явный запрет Reader на таблицы с секретами и продажами
DENY SELECT, INSERT, UPDATE, DELETE ON dbo.Users TO pharmacy_reader_role;
DENY SELECT, INSERT, UPDATE, DELETE ON dbo.TelegramLinkCodes TO pharmacy_reader_role;
DENY SELECT, INSERT, UPDATE, DELETE ON dbo.LoginChallenges TO pharmacy_reader_role;
DENY SELECT, INSERT, UPDATE, DELETE ON dbo.RecoveryCodes TO pharmacy_reader_role;
DENY SELECT, INSERT, UPDATE, DELETE ON dbo.AuditLog TO pharmacy_reader_role;
DENY SELECT, INSERT, UPDATE, DELETE ON dbo.Sales TO pharmacy_reader_role;
DENY SELECT, INSERT, UPDATE, DELETE ON dbo.SaleItems TO pharmacy_reader_role;
GO

-- 4. Назначение прав роли Pharmacist (работа со складом, препаратами и продажами)
GRANT SELECT ON dbo.Categories TO pharmacy_pharmacist_role;
GRANT SELECT ON dbo.Suppliers TO pharmacy_pharmacist_role;
GRANT SELECT, INSERT, UPDATE ON dbo.Medicines TO pharmacy_pharmacist_role;
GRANT SELECT, INSERT, UPDATE ON dbo.StockBatches TO pharmacy_pharmacist_role;
GRANT SELECT, INSERT, UPDATE ON dbo.Customers TO pharmacy_pharmacist_role;
GRANT SELECT, INSERT ON dbo.Sales TO pharmacy_pharmacist_role;
GRANT SELECT, INSERT ON dbo.SaleItems TO pharmacy_pharmacist_role;
GRANT EXECUTE ON dbo.sp_ProcessSale TO pharmacy_pharmacist_role;
GRANT EXECUTE ON dbo.sp_RestockMedicine TO pharmacy_pharmacist_role;
GRANT EXECUTE ON dbo.fn_GetMedicineStock TO pharmacy_pharmacist_role;
GRANT EXECUTE ON dbo.fn_GetSaleTotal TO pharmacy_pharmacist_role;
GRANT SELECT ON dbo.fn_GetExpiredBatches TO pharmacy_pharmacist_role;

-- Явный запрет Pharmacist на управление учетными записями пользователей и просмотр AuditLog
DENY INSERT, UPDATE, DELETE ON dbo.Users TO pharmacy_pharmacist_role;
DENY SELECT, INSERT, UPDATE, DELETE ON dbo.AuditLog TO pharmacy_pharmacist_role;
GO

-- 5. Назначение прав роли Admin (полный административный доступ)
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.Roles TO pharmacy_admin_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.Users TO pharmacy_admin_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.TelegramLinkCodes TO pharmacy_admin_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.LoginChallenges TO pharmacy_admin_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.RecoveryCodes TO pharmacy_admin_role;
GRANT SELECT, INSERT ON dbo.AuditLog TO pharmacy_admin_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.Categories TO pharmacy_admin_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.Suppliers TO pharmacy_admin_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.Medicines TO pharmacy_admin_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.StockBatches TO pharmacy_admin_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.Customers TO pharmacy_admin_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.Sales TO pharmacy_admin_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.SaleItems TO pharmacy_admin_role;
GRANT SELECT ON dbo.v_user_accounts TO pharmacy_admin_role;
GRANT EXECUTE ON dbo.sp_ProcessSale TO pharmacy_admin_role;
GRANT EXECUTE ON dbo.sp_RestockMedicine TO pharmacy_admin_role;
GRANT EXECUTE ON dbo.sp_ApproveUser TO pharmacy_admin_role;
GRANT EXECUTE ON dbo.fn_GetMedicineStock TO pharmacy_admin_role;
GRANT EXECUTE ON dbo.fn_GetSaleTotal TO pharmacy_admin_role;
GRANT SELECT ON dbo.fn_GetExpiredBatches TO pharmacy_admin_role;
GRANT EXECUTE ON dbo.fn_IsAccountLocked TO pharmacy_admin_role;
GO

PRINT 'Скрипт 06_roles_permissions.sql выполнен успешно.';
GO
