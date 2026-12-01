USE [PharmacyAuthDB];
GO

SET XACT_ABORT ON;
BEGIN TRANSACTION;

IF COL_LENGTH(N'dbo.EventLog', N'archive_id') IS NULL
BEGIN
    ALTER TABLE dbo.EventLog ADD archive_id UNIQUEIDENTIFIER NOT NULL
        CONSTRAINT DF_EventLog_ArchiveId DEFAULT (NEWID());
    ALTER TABLE dbo.EventLog ADD CONSTRAINT UQ_EventLog_ArchiveId UNIQUE (archive_id);
END;

IF EXISTS (SELECT 1 FROM sys.check_constraints WHERE name=N'CK_EventLog_Source'
           AND parent_object_id=OBJECT_ID(N'dbo.EventLog') AND definition NOT LIKE N'%''sql''%')
BEGIN
    ALTER TABLE dbo.EventLog DROP CONSTRAINT CK_EventLog_Source;
    ALTER TABLE dbo.EventLog ADD CONSTRAINT CK_EventLog_Source CHECK (source IN ('app', 'bot', 'sql'));
END;

IF OBJECT_ID(N'dbo.SqlAuditCheckpoint', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.SqlAuditCheckpoint (
        checkpoint_id TINYINT NOT NULL PRIMARY KEY CHECK (checkpoint_id = 1),
        file_name NVARCHAR(260) NOT NULL,
        record_offset BIGINT NOT NULL,
        sequence_number INT NOT NULL
    );
END;

DENY SELECT ON dbo.EventLog TO pharmacy_pharmacist_role;

IF OBJECT_ID(N'dbo.AuditLog', N'U') IS NOT NULL
BEGIN
    INSERT dbo.EventLog (event_time, category, level, event_code, result, user_id, actor_login, source, message, details)
    SELECT a.event_time, 'SYSTEM',
           CASE WHEN a.status IN ('FAILURE','FAILED','ERROR') THEN 'ERROR'
                WHEN a.status='WARNING' THEN 'WARNING' ELSE 'INFO' END,
           a.event_type, CASE WHEN a.status='SUCCESS' THEN 'SUCCESS'
                             WHEN a.status IN ('FAILURE','FAILED','ERROR') THEN 'FAILURE' END,
           u.user_id, a.user_login, 'app', LEFT(COALESCE(a.details, a.event_type),500),
           (SELECT a.log_id AS legacy_audit_id, a.details AS legacy_details FOR JSON PATH, WITHOUT_ARRAY_WRAPPER)
    FROM dbo.AuditLog a LEFT JOIN dbo.Users u ON u.user_id=a.user_id
    WHERE NOT EXISTS (
        SELECT 1 FROM dbo.EventLog e
        WHERE e.event_time=CAST(a.event_time AS datetime2(3)) AND e.event_code=a.event_type
    );
    DENY SELECT, INSERT, UPDATE, DELETE ON dbo.AuditLog TO pharmacy_admin_role;
END;

COMMIT TRANSACTION;
GO
