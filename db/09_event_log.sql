-- ============================================================================
-- Скрипт 09: Централизованный журнал событий безопасности и аудита (EventLog)
-- Идемпотентный скрипт
-- ============================================================================

USE [PharmacyAuthDB];
GO

-- 1. Создание таблицы EventLog
IF OBJECT_ID(N'dbo.EventLog', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.EventLog (
        log_id BIGINT IDENTITY(1,1) CONSTRAINT PK_EventLog PRIMARY KEY,
        event_time DATETIME2(3) NOT NULL CONSTRAINT DF_EventLog_EventTime DEFAULT (SYSUTCDATETIME()),
        category NVARCHAR(20) NOT NULL CONSTRAINT CK_EventLog_Category 
            CHECK (category IN ('SYSTEM', 'AUTH', 'ACCESS', 'USER_ACTION', 'DATA', 'BACKUP')),
        level NVARCHAR(10) NOT NULL CONSTRAINT CK_EventLog_Level 
            CHECK (level IN ('DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL')),
        event_code NVARCHAR(50) NOT NULL,
        result NVARCHAR(10) NULL CONSTRAINT CK_EventLog_Result 
            CHECK (result IN ('SUCCESS', 'FAILURE') OR result IS NULL),
        user_id INT NULL CONSTRAINT FK_EventLog_Users REFERENCES dbo.Users(user_id) ON DELETE SET NULL,
        actor_login NVARCHAR(100) NULL,
        auth_method NVARCHAR(20) NULL CONSTRAINT CK_EventLog_AuthMethod 
            CHECK (auth_method IN ('password', 'telegram', 'google') OR auth_method IS NULL),
        source NVARCHAR(10) NOT NULL CONSTRAINT DF_EventLog_Source DEFAULT ('app')
            CONSTRAINT CK_EventLog_Source CHECK (source IN ('app', 'bot')),
        host_name NVARCHAR(100) NULL CONSTRAINT DF_EventLog_HostName DEFAULT (HOST_NAME()),
        message NVARCHAR(500) NOT NULL,
        details NVARCHAR(MAX) NULL CONSTRAINT CK_EventLog_Details_JSON 
            CHECK (details IS NULL OR ISJSON(details) = 1)
    );

    -- Индексы согласно требованиям ТЗ
    CREATE INDEX IX_EventLog_EventTime ON dbo.EventLog(event_time DESC);
    CREATE INDEX IX_EventLog_User_Time ON dbo.EventLog(user_id, event_time DESC);
    CREATE INDEX IX_EventLog_Code_Time ON dbo.EventLog(event_code, event_time DESC);
    CREATE INDEX IX_EventLog_Category_Level ON dbo.EventLog(category, level, event_time DESC);

    PRINT N'Таблица dbo.EventLog и индексы успешно созданы.';
END
ELSE
BEGIN
    PRINT N'Таблица dbo.EventLog уже существует.';
END
GO

-- 2. Разграничение прав: приложению даётся INSERT, а UPDATE и DELETE запрещены (DENY)
GRANT SELECT, INSERT ON dbo.EventLog TO pharmacy_admin_role;
GRANT SELECT, INSERT ON dbo.EventLog TO pharmacy_pharmacist_role;
GRANT INSERT ON dbo.EventLog TO pharmacy_reader_role;

-- Строгий запрет на модификацию и удаление записей журнала
DENY UPDATE, DELETE ON dbo.EventLog TO pharmacy_admin_role;
DENY UPDATE, DELETE ON dbo.EventLog TO pharmacy_pharmacist_role;
DENY UPDATE, DELETE ON dbo.EventLog TO pharmacy_reader_role;
DENY SELECT ON dbo.EventLog TO pharmacy_reader_role;
GO

PRINT N'Права доступа и запреты DENY для dbo.EventLog применены.';
GO

-- 3. Миграция исторических записей из dbo.AuditLog в dbo.EventLog
IF OBJECT_ID(N'dbo.AuditLog', N'U') IS NOT NULL
BEGIN
    INSERT INTO dbo.EventLog (event_time, category, level, event_code, result, user_id, actor_login, auth_method, source, message, details)
    SELECT 
        a.event_time,
        CASE 
            WHEN a.event_type LIKE '%LOGIN%' OR a.event_type LIKE '%REGISTER%' OR a.event_type LIKE '%PASSWORD%' OR a.event_type LIKE '%2FA%' OR a.event_type LIKE '%TG%' THEN 'AUTH'
            WHEN a.event_type LIKE '%ACCESS%' OR a.event_type LIKE '%ROLE%' OR a.event_type LIKE '%BLOCK%' THEN 'ACCESS'
            WHEN a.event_type LIKE '%BACKUP%' OR a.event_type LIKE '%RESTORE%' THEN 'BACKUP'
            WHEN a.event_type LIKE '%SALE%' OR a.event_type LIKE '%STOCK%' OR a.event_type LIKE '%MEDICINE%' THEN 'DATA'
            ELSE 'SYSTEM'
        END AS category,
        CASE 
            WHEN a.status = 'SUCCESS' THEN 'INFO'
            WHEN a.status = 'WARNING' THEN 'WARNING'
            WHEN a.status = 'CRITICAL' THEN 'CRITICAL'
            WHEN a.status = 'ERROR' THEN 'ERROR'
            ELSE 'INFO'
        END AS level,
        ISNULL(a.event_type, 'HISTORIC_EVENT') AS event_code,
        CASE 
            WHEN a.status = 'SUCCESS' THEN 'SUCCESS'
            WHEN a.status IN ('FAILED', 'FAILURE', 'WARNING', 'ERROR') THEN 'FAILURE'
            ELSE NULL 
        END AS result,
        a.user_id,
        ISNULL(a.user_login, '-') AS actor_login,
        CASE 
            WHEN a.event_type LIKE '%GOOGLE%' THEN 'google'
            WHEN a.event_type LIKE '%TG%' OR a.event_type LIKE '%TELEGRAM%' THEN 'telegram'
            ELSE 'password'
        END AS auth_method,
        'app' AS source,
        LEFT(ISNULL(a.details, a.event_type), 500) AS message,
        CASE 
            WHEN a.details IS NOT NULL AND ISJSON(a.details) = 1 THEN a.details 
            WHEN a.details IS NOT NULL THEN (SELECT a.details AS [legacy_details] FOR JSON PATH, WITHOUT_ARRAY_WRAPPER)
            ELSE NULL 
        END AS details
    FROM dbo.AuditLog a
    WHERE NOT EXISTS (
        SELECT 1 FROM dbo.EventLog e 
        WHERE e.event_time = a.event_time AND e.event_code = a.event_type
    );

    PRINT N'Исторические данные из dbo.AuditLog успешно перенесены в dbo.EventLog.';
END
GO
