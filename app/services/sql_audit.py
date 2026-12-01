"""Перенос метаданных SQL Server Audit в журнал событий приложения."""

from contextlib import closing
import json
from itertools import groupby
from uuid import NAMESPACE_URL, uuid5

import pyodbc

from app.config import config
from app.services import ServiceError

BATCH_SIZE = 500


def import_sql_audit() -> int:
    connection_string = config.get_admin_connection_string(database=config.db_name, application_name="PharmacyIS.Audit")
    with closing(pyodbc.connect(connection_string, timeout=5)) as connection:
        cursor = connection.cursor()
        cursor.execute(f"USE [{config.db_name.replace(']', ']]')}]; SET NOCOUNT ON;")
        directory = cursor.execute("""
            SELECT TOP (1) log_file_path FROM sys.server_file_audits
            WHERE name=N'PharmacyIS_SQL' AND is_state_enabled=1;
        """).fetchval()
        if not directory:
            raise ServiceError("SQL Server Audit PharmacyIS_SQL выключен или недоступен.")
        lock = cursor.execute("""
            DECLARE @result int;
            EXEC @result=sys.sp_getapplock @Resource=N'PharmacyIS.SqlAuditImport',
                @LockMode=N'Exclusive', @LockTimeout=0;
            SELECT @result;
        """).fetchval()
        if lock < 0:
            return 0
        checkpoint = cursor.execute("""
            SELECT file_name, record_offset FROM dbo.SqlAuditCheckpoint WHERE checkpoint_id=1;
        """).fetchone() or ("", -1)
        pattern = directory.rstrip("\\/") + "\\PharmacyIS_SQL_*.sqlaudit"
        initial_file, offset = checkpoint
        audit_query = """
            SELECT file_name, audit_file_offset, sequence_number, event_time, action_id, succeeded,
                session_server_principal_name, schema_name, object_name, host_name, application_name,
                affected_rows, response_rows
            FROM (
                SELECT TOP (?) WITH TIES * FROM sys.fn_get_audit_file(?, ?, ?)
                WHERE database_name=? AND ISNULL(application_name, '') <> N'PharmacyIS.Audit'
                    AND NOT (ISNULL(application_name, '')=N'PharmacyIS' AND ISNULL(object_name, '') IN (N'EventLog', N'SqlAuditCheckpoint'))
                    AND NOT (ISNULL(application_name, '')=N'PharmacyIS' AND ISNULL(schema_name, '')=N'sys')
                ORDER BY file_name, audit_file_offset
            ) AS pending
            ORDER BY file_name, audit_file_offset, event_time, session_id, sequence_group_id, sequence_number,
                     action_id, schema_name, object_name, succeeded, affected_rows, response_rows;
        """
        try:
            rows = cursor.execute(audit_query, BATCH_SIZE, pattern, initial_file or None,
                                  offset if initial_file else None, config.db_name).fetchall()
        except pyodbc.Error as exc:
            if not initial_file or "(33201)" not in str(exc):
                raise
            # If the native audit rotated past this checkpoint, process the retained files.
            rows = cursor.execute(audit_query, BATCH_SIZE, pattern, None, None, config.db_name).fetchall()
        imported = 0
        numbered = ((number, row) for _, group in groupby(rows, key=lambda row: (row[0], row[1]))
                    for number, row in enumerate(group))
        for number, row in numbered:
            file_name, offset, sequence, event_time, action, succeeded, login, schema, name, host, app, affected, returned = row
            code = "SQL_" + action.strip()
            record_key = f"pharmacy-audit:{config.db_name}:{file_name}:{offset}:{sequence}"
            if number:
                record_key += f":{number}"
            archive_id = str(uuid5(NAMESPACE_URL, record_key))
            details = json.dumps({"schema": schema, "object": name, "client": app,
                                  "permission_check_passed": bool(succeeded)}, ensure_ascii=False)
            target = ".".join(value for value in (schema, name) if value) or config.db_name
            # SQL text and parameter values can contain credentials and personal data.
            cursor.execute("""
                DECLARE @archive_id uniqueidentifier = ?;
                IF NOT EXISTS (SELECT 1 FROM dbo.EventLog WITH (UPDLOCK, HOLDLOCK) WHERE archive_id=@archive_id)
                    INSERT dbo.EventLog (archive_id, event_time, category, level, event_code, result,
                        actor_login, source, host_name, message, details)
                    VALUES (@archive_id, ?, 'DATA', ?, ?, ?, ?, 'sql', ?, ?, ?);
            """, archive_id, event_time, "INFO" if succeeded else "WARNING", code,
                None if succeeded else "FAILURE", login[:100] if login else None,
                host[:100] if host else None, f"SQL Server: {action.strip()} · {target}"[:500], details)
            imported += 1
        if rows:
            latest_file, latest_offset, latest_sequence = rows[-1][:3]
            cursor.execute("""
                UPDATE dbo.SqlAuditCheckpoint SET file_name=?, record_offset=?, sequence_number=? WHERE checkpoint_id=1;
                IF @@ROWCOUNT=0 INSERT dbo.SqlAuditCheckpoint VALUES (1, ?, ?, ?);
            """, latest_file, latest_offset, latest_sequence, latest_file, latest_offset, latest_sequence)
        connection.commit()
    return imported
