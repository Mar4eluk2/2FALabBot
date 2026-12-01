USE [master];
GO

IF NOT EXISTS (SELECT 1 FROM sys.server_audits WHERE name=N'PharmacyIS_SQL')
BEGIN
    DECLARE @directory NVARCHAR(260) = CONVERT(NVARCHAR(260), SERVERPROPERTY('InstanceDefaultLogPath'));
    IF @directory IS NULL THROW 50001, 'SQL Server default log path is unavailable.', 1;
    DECLARE @create NVARCHAR(MAX) = N'CREATE SERVER AUDIT [PharmacyIS_SQL]
        TO FILE (FILEPATH=N''' + REPLACE(@directory, '''', '''''') + N''', MAXSIZE=128 MB, MAX_ROLLOVER_FILES=32)
        WITH (QUEUE_DELAY=1000, ON_FAILURE=CONTINUE)
        WHERE ([database_name]=N''PharmacyAuthDB'');';
    EXEC sys.sp_executesql @create;
END;
ALTER SERVER AUDIT [PharmacyIS_SQL] WITH (STATE=ON);
GO

IF NOT EXISTS (SELECT 1 FROM sys.server_audit_specifications WHERE name=N'PharmacyIS_BackupAudit')
    CREATE SERVER AUDIT SPECIFICATION [PharmacyIS_BackupAudit]
        FOR SERVER AUDIT [PharmacyIS_SQL] ADD (BACKUP_RESTORE_GROUP) WITH (STATE=ON);
GO

USE [PharmacyAuthDB];
GO

IF NOT EXISTS (SELECT 1 FROM sys.database_audit_specifications WHERE name=N'PharmacyIS_DbAudit')
    CREATE DATABASE AUDIT SPECIFICATION [PharmacyIS_DbAudit]
        FOR SERVER AUDIT [PharmacyIS_SQL]
        ADD (SELECT, INSERT, UPDATE, DELETE, EXECUTE ON DATABASE::[PharmacyAuthDB] BY [public]),
        ADD (SCHEMA_OBJECT_CHANGE_GROUP),
        ADD (DATABASE_OBJECT_CHANGE_GROUP),
        ADD (DATABASE_PRINCIPAL_CHANGE_GROUP),
        ADD (DATABASE_PERMISSION_CHANGE_GROUP),
        ADD (SCHEMA_OBJECT_PERMISSION_CHANGE_GROUP)
        WITH (STATE=ON);
ELSE IF EXISTS (SELECT 1 FROM sys.database_audit_specifications WHERE name=N'PharmacyIS_DbAudit' AND is_state_enabled=0)
    ALTER DATABASE AUDIT SPECIFICATION [PharmacyIS_DbAudit] WITH (STATE=ON);
GO
