"""Создание, проверка и восстановление зашифрованных копий SQL Server."""

from __future__ import annotations

from contextlib import closing, contextmanager
import datetime
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from typing import Any
from uuid import uuid4

import pyodbc

from app.config import config
from app.db.connection import get_cursor
from app.security.backup_crypto import decrypt_into, encrypted_writer
from app.services import AccessDeniedError, ServiceError, UserSession
from app.services.event_backup import merge_event_archive, write_event_archive
from app.services.event_log_service import log_event
from app.services.user_service import UserService


def _sql_command(sql: str, *args) -> None:
    with closing(pyodbc.connect(config.get_admin_connection_string(), autocommit=True, timeout=5)) as conn:
        cursor = conn.cursor()
        cursor.execute("USE [master];")
        cursor.execute(sql, *args)
        while cursor.nextset():
            pass


def _db_identifier() -> str:
    return "[" + config.db_name.replace("]", "]]") + "]"


@contextmanager
def _database_operation():
    resource = f"PharmacyIS Backup {config.db_name}"
    with closing(pyodbc.connect(config.get_admin_connection_string(), autocommit=True, timeout=5)) as conn:
        cursor = conn.cursor()
        cursor.execute("USE [master]; SET NOCOUNT ON;")
        result = cursor.execute("""
            DECLARE @result int;
            EXEC @result=sys.sp_getapplock @Resource=?, @LockMode='Exclusive',
                @LockOwner='Session', @LockTimeout=0;
            SELECT @result;
        """, resource).fetchval()
        if result < 0:
            raise ServiceError("Другая операция резервного копирования базы уже выполняется.")
        try:
            yield
        finally:
            cursor.execute("EXEC sys.sp_releaseapplock @Resource=?, @LockOwner='Session';", resource)


@contextmanager
def _private_sql_directory(directory: Path):
    """Открытые рабочие файлы доступны только оператору Windows и службе SQL Server."""
    with closing(pyodbc.connect(config.get_admin_connection_string(), autocommit=True, timeout=5)) as conn:
        service_account = conn.cursor().execute("""
            SELECT service_account FROM sys.dm_server_services WHERE process_id=SERVERPROPERTY('ProcessID');
        """).fetchval()
    if not service_account:
        raise ServiceError("Не удалось определить учётную запись службы SQL Server.")
    identity = subprocess.check_output(["whoami", "/user", "/fo", "csv", "/nh"], creationflags=subprocess.CREATE_NO_WINDOW)
    sid = re.search(rb"S-1-(?:\d+-)*\d+", identity).group().decode("ascii")
    with TemporaryDirectory(prefix=".sql-stage-", dir=directory) as folder:
        subprocess.run([
            "icacls", folder, "/inheritance:r", "/grant:r", f"*{sid}:(OI)(CI)F", f"{service_account}:(OI)(CI)M",
        ], check=True, capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
        yield Path(folder)


@contextmanager
def _readable_sql_backup(path: Path, directory: Path):
    if not path.is_file():
        raise ServiceError(f"Файл резервной копии не найден: {path.name}")
    with _private_sql_directory(directory) as temporary:
        raw = temporary / "database.bak"
        with raw.open("xb") as output:
            if path.suffix.lower() == ".bak":
                with path.open("rb") as source:
                    shutil.copyfileobj(source, output)
            else:
                decrypt_into(path, b"D", output)
        yield raw


def _verify_sql_backup(path: Path) -> None:
    with closing(pyodbc.connect(config.get_admin_connection_string(), autocommit=True, timeout=5)) as conn:
        cursor = conn.cursor()
        cursor.execute("USE [master];")
        cursor.execute("RESTORE HEADERONLY FROM DISK = ?;", str(path))
        names = [column[0].lower() for column in cursor.description]
        sets = cursor.fetchall()
        if (len(sets) != 1 or sets[0][names.index("databasename")] != config.db_name
                or sets[0][names.index("backuptype")] != 1):
            raise ServiceError("Файл должен содержать одну полную копию текущей базы данных.")
        cursor.execute("RESTORE VERIFYONLY FROM DISK = ? WITH CHECKSUM;", str(path))
        while cursor.nextset():
            pass


def upgrade_restored_schema() -> bool:
    root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[2])) / "db"
    with closing(pyodbc.connect(config.get_admin_connection_string(), autocommit=True, timeout=5)) as conn:
        cursor = conn.cursor()
        cursor.execute(f"USE {_db_identifier()};")
        has_event_log = cursor.execute("SELECT OBJECT_ID(N'dbo.EventLog', N'U');").fetchval() is not None
        legacy_ids = cursor.execute("SELECT COL_LENGTH(N'dbo.EventLog', N'archive_id');").fetchval() is None
        scripts = ["12_event_log_upgrade.sql", "04_procedures.sql", "13_sql_audit.sql"]
        if not has_event_log:
            scripts.insert(0, "09_event_log.sql")
        for name in scripts:
            source = (root / name).read_text(encoding="utf-8-sig")
            source = source.replace("[PharmacyAuthDB]", _db_identifier()).replace(
                "N''PharmacyAuthDB''", "N''" + config.db_name.replace("'", "''''") + "''",
            )
            for batch in re.split(r"(?mi)^GO[ \t]*$", source):
                if batch.strip():
                    cursor.execute(batch)
                    while cursor.nextset():
                        pass
    return legacy_ids


class BackupService:
    @staticmethod
    def _assert_admin(caller: UserSession) -> None:
        if caller.role_name != "admin":
            log_event("ACCESS", "ACCESS_DENIED", "WARNING", "FAILURE", caller,
                      "Доступ к резервному копированию разрешён администратору.")
            raise AccessDeniedError("Операция доступна только администратору.")

    @staticmethod
    def _get_backup_directory() -> Path:
        directory = Path(config.backup_dir)
        directory.mkdir(parents=True, exist_ok=True)
        return directory.resolve()

    @classmethod
    def list_backups(cls, caller: UserSession) -> list[dict[str, Any]]:
        cls._assert_admin(caller)
        with get_cursor() as cursor:
            cursor.execute("SELECT * FROM dbo.BackupHistory ORDER BY backup_time DESC;")
            columns = [col[0] for col in cursor.description]
            return [dict(zip(columns, row)) for row in cursor]

    @classmethod
    def create_backup(cls, caller: UserSession, backup_type: str = "MANUAL",
                      custom_file_name: str | None = None) -> dict[str, Any]:
        cls._assert_admin(caller)
        with _database_operation():
            return cls._create_backup(caller, backup_type, custom_file_name)

    @classmethod
    def create_scheduled_backup(cls, run_id: str) -> dict[str, Any]:
        with _database_operation():
            return cls._create_backup(None, "AUTOMATIC", f"database_{run_id}.phbdb")

    @classmethod
    def _create_backup(cls, caller: UserSession | None, backup_type: str,
                       custom_file_name: str | None) -> dict[str, Any]:
        timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        name = custom_file_name or f"{config.db_name}_{backup_type.lower()}_{timestamp}_{uuid4().hex[:8]}.phbdb"
        if Path(name).name != name or not name.endswith(".phbdb"):
            raise ServiceError("Имя копии базы должно быть именем файла .phbdb без каталога.")
        path = cls._get_backup_directory() / name
        size = None
        try:
            with encrypted_writer(path, b"D") as output, _private_sql_directory(path.parent) as temporary:
                raw = temporary / "database.bak"
                _sql_command(f"BACKUP DATABASE {_db_identifier()} TO DISK = ? WITH COPY_ONLY, INIT, CHECKSUM;", str(raw))
                _verify_sql_backup(raw)
                with raw.open("rb") as source:
                    shutil.copyfileobj(source, output, length=1024 * 1024)
            size = path.stat().st_size
        except Exception as exc:
            cls._record(path, caller, backup_type, "FAILED", None)
            log_event("BACKUP", "BACKUP_FAILED", "ERROR", "FAILURE", caller,
                      "Не удалось создать зашифрованную копию базы.", {"file_name": name})
            raise ServiceError(f"Ошибка копирования базы: {exc}") from exc
        cls._record(path, caller, backup_type, "SUCCESS", size)
        log_event("BACKUP", "BACKUP_CREATED", result="SUCCESS", user=caller,
                  message="Создана зашифрованная копия базы.", details={"file_name": name, "size_bytes": size})
        return {"file_name": name, "file_path": str(path), "file_size": size, "status": "SUCCESS"}

    @staticmethod
    def _record(path: Path, caller: UserSession | None, backup_type: str, status: str, size: int | None) -> None:
        try:
            with get_cursor(autocommit=True, skip_log=True) as cursor:
                cursor.execute("""
                    INSERT dbo.BackupHistory (backup_type, file_name, file_path, file_size_bytes,
                        created_by, creator_login, status, checksum_verified, details)
                    VALUES (?, ?, ?, ?, (SELECT user_id FROM dbo.Users WHERE user_id=?), ?, ?, ?, ?);
                """, backup_type, path.name, str(path), size, caller.user_id if caller else None,
                    caller.login if caller else None, status, size is not None, json.dumps({"encrypted": True}))
        except Exception:
            log_event("BACKUP", "BACKUP_HISTORY_FAILED", "WARNING", "FAILURE", caller,
                      "Не удалось записать операцию в историю копий.", {"file_name": path.name})

    @classmethod
    def verify_backup(cls, caller: UserSession, file_path: str) -> bool:
        cls._assert_admin(caller)
        path = Path(file_path)
        try:
            with _readable_sql_backup(path, cls._get_backup_directory()) as raw:
                _verify_sql_backup(raw)
        except Exception:
            log_event("BACKUP", "BACKUP_VERIFY_FAILED", "ERROR", "FAILURE", caller,
                      "Проверка резервной копии базы не пройдена.", {"file_name": path.name})
            raise
        with get_cursor(autocommit=True, skip_log=True) as cursor:
            cursor.execute("UPDATE dbo.BackupHistory SET checksum_verified=1 WHERE file_path=?;", str(path.resolve()))
        log_event("BACKUP", "RESTORE_VERIFIED", result="SUCCESS", user=caller,
                  message="Целостность резервной копии базы подтверждена.", details={"file_name": path.name})
        return True

    @classmethod
    def restore_database(cls, caller: UserSession, backup_file_path: str, admin_password: str,
                         confirm_db_name: str) -> dict[str, Any]:
        cls._assert_admin(caller)
        UserService.verify_admin_password(caller, admin_password)
        if confirm_db_name.strip() != config.db_name:
            raise ServiceError("Имя базы данных для подтверждения введено неверно.")
        with _database_operation():
            return cls._restore_database(caller, backup_file_path)

    @classmethod
    def _restore_database(cls, caller: UserSession, backup_file_path: str) -> dict[str, Any]:
        path = Path(backup_file_path)
        directory = cls._get_backup_directory()
        event_copy = directory / f"pre_restore_events_{uuid4().hex}.phbevents"
        log_event("BACKUP", "RESTORE_STARTED", "WARNING", user=caller,
                  message="Начато восстановление базы данных.", details={"file_name": path.name})
        try:
            with _readable_sql_backup(path, directory) as raw:
                _verify_sql_backup(raw)
                safety = cls._create_backup(caller, "PRE_RESTORE", None)
                write_event_archive(event_copy)
                db = _db_identifier()
                try:
                    _sql_command(f"""
                        ALTER DATABASE {db} SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
                        RESTORE DATABASE {db} FROM DISK = ? WITH REPLACE, RECOVERY;
                        ALTER DATABASE {db} SET MULTI_USER;
                    """, str(raw))
                except Exception:
                    try:
                        _sql_command(f"ALTER DATABASE {db} SET MULTI_USER WITH ROLLBACK IMMEDIATE;")
                    except Exception:
                        pass
                    raise
            legacy_ids = upgrade_restored_schema()
            restored_count = merge_event_archive(event_copy, match_legacy=legacy_ids)
        except Exception as exc:
            log_event("BACKUP", "RESTORE_FAILED", "CRITICAL", "FAILURE", caller,
                      message="Восстановление базы или журнала прервано.",
                      details={"file_name": path.name, "event_archive": event_copy.name})
            suffix = f" Копия журнала сохранена в {event_copy.name}." if event_copy.exists() else ""
            raise ServiceError(f"Восстановление базы или журнала не завершено: {exc}.{suffix}") from exc
        log_event("BACKUP", "RESTORE_OK", result="SUCCESS", user=caller,
                  message="База восстановлена, журнал событий объединён.",
                  details={"file_name": path.name, "events_added": restored_count})
        return {"status": "SUCCESS", "file_name": path.name, "restored_events_count": restored_count,
                "pre_restore_backup": safety["file_name"]}
