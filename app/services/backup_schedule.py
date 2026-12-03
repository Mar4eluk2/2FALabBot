"""Расписание резервных копий БД и приложения для текущего пользователя Windows."""

from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
import json
import logging
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import NamedTemporaryFile
from threading import Event, Thread
from uuid import uuid4
from zipfile import ZipFile, ZIP_DEFLATED

from app.config import config
from app.security.backup_crypto import encrypted_writer, state_directory
from app.services import ServiceError, UserSession
from app.services.backup_service import BackupService, _database_operation
from app.services.event_backup import MAX_RETENTION_DAYS, archive_expired_events
from app.services.event_log_service import flush_fallback_events, log_event
from app.services.sql_audit import BATCH_SIZE, import_sql_audit, update_import_status

logger = logging.getLogger(__name__)
FROZEN = getattr(sys, "frozen", False)
APP_DIR = Path(sys.executable).resolve().parent if FROZEN else Path(__file__).resolve().parents[2]
DEPLOYMENT = sha256(str(APP_DIR).casefold().encode()).hexdigest()[:12]
BACKUP_JOBS = {"database": ("database",), "application": ("application",), "both": ("database", "application")}
MIN_HOURS = 1
MAX_HOURS = 24 * 365


def _settings_path() -> Path:
    return state_directory() / f"schedule-{DEPLOYMENT}.json"


def _retention_path() -> Path:
    database = sha256(f"{config.db_server}/{config.db_name}".casefold().encode()).hexdigest()[:12]
    return state_directory() / f"event-retention-{DEPLOYMENT}-{database}.json"


def read_schedule() -> dict:
    try:
        return json.loads(_settings_path().read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}


def _write_schedule(settings: dict) -> None:
    _write_settings(_settings_path(), settings)


def _write_settings(path: Path, settings: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, encoding="utf-8", mode="w", delete=False) as output:
        temporary = Path(output.name)
        try:
            json.dump(settings, output)
            output.close()
            temporary.replace(path)
        finally:
            output.close()
            temporary.unlink(missing_ok=True)


@contextmanager
def _worker_lock():
    import msvcrt

    path = _settings_path().with_suffix(".lock")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("ab+") as handle:
        handle.seek(0)
        try:
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            yield False
        else:
            try:
                yield True
            finally:
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)


def _register_windows_task() -> None:
    invocation = [sys.executable]
    if not FROZEN:
        pythonw = Path(sys.executable).with_name("pythonw.exe")
        if pythonw.is_file():
            invocation[0] = str(pythonw)
        invocation.append(str(APP_DIR / "main.py"))
    invocation.append("--backup-worker")
    account = os.environ.get("USERNAME", "")
    domain = os.environ.get("USERDOMAIN")
    if domain:
        account = f"{domain}\\{account}"
    result = subprocess.run([
        "schtasks", "/Create", "/TN", f"PharmacyIS Backup {DEPLOYMENT}", "/SC", "MINUTE", "/MO", "5",
        "/TR", subprocess.list2cmdline(invocation), "/RU", account, "/IT", "/F",
    ], capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode:
        raise ServiceError("Планировщик Windows отклонил задачу. Проверьте разрешения текущего пользователя Windows.")


def configure_schedule(caller: UserSession, intervals: dict[str, int]) -> None:
    BackupService._assert_admin(caller)
    if not intervals.keys() <= BACKUP_JOBS.keys() or ("both" in intervals and len(intervals) > 1):
        raise ServiceError("Выберите совместное или раздельное расписание.")
    if any(type(hours) is not int or not MIN_HOURS <= hours <= MAX_HOURS for hours in intervals.values()):
        raise ServiceError(f"Допустимый интервал в часах: {MIN_HOURS}–{MAX_HOURS}.")
    with _worker_lock() as acquired:
        if not acquired:
            raise ServiceError("Выполняется резервное копирование. Повторите после его завершения.")
        old = read_schedule()
        now = datetime.now(timezone.utc).timestamp()
        new = {job: old[job] if old.get(job, {}).get("hours") == hours else
               {"hours": hours, "due": now + hours * 3600} for job, hours in intervals.items()}
        if new:
            _register_windows_task()
        _write_schedule(new)
    log_event("BACKUP", "BACKUP_SCHEDULE_CHANGED", result="SUCCESS", user=caller,
              message="Изменено расписание резервного копирования.", details={"interval_hours": intervals})


def _retention_settings() -> dict:
    try:
        settings = json.loads(_retention_path().read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"days": 0}
    days = settings.get("days") if isinstance(settings, dict) else None
    if type(days) is not int or not 0 <= days <= MAX_RETENTION_DAYS:
        raise ServiceError("Некорректный срок хранения журнала.")
    return settings


def read_event_retention() -> int:
    return _retention_settings()["days"]


def configure_event_retention(caller: UserSession, days: int) -> None:
    BackupService._assert_admin(caller)
    if type(days) is not int or not 0 <= days <= MAX_RETENTION_DAYS:
        raise ServiceError(f"Укажите срок хранения от 0 до {MAX_RETENTION_DAYS} суток.")
    with _worker_lock() as acquired:
        if not acquired:
            raise ServiceError("Выполняется резервное копирование или архивирование журнала. Повторите позже.")
        if days:
            _register_windows_task()
        _write_settings(_retention_path(), {"days": days})
    log_event("BACKUP", "EVENT_RETENTION_CHANGED", result="SUCCESS", user=caller,
              message="Изменён срок хранения журнала событий.", details={"days": days})


def run_event_retention() -> None:
    if not _retention_path().is_file():
        return
    with _worker_lock() as acquired:
        if not acquired:
            return
        settings = _retention_settings()
        days = settings["days"]
        if not days:
            return
        path = _retention_path()
        now = datetime.now(timezone.utc).timestamp()
        if settings.get("retry_after", 0) > now:
            return
        try:
            with _database_operation():
                result = archive_expired_events(BackupService._get_backup_directory(), days)
        except Exception as exc:
            _write_settings(path, {"days": days, "retry_after": now + 300})
            log_event("BACKUP", "EVENT_ARCHIVE_FAILED", "ERROR", "FAILURE",
                      message="Не удалось архивировать просроченные события.",
                      details={"error_type": type(exc).__name__, "days": days})
        else:
            if result is not None:
                archive, count = result
                log_event("BACKUP", "EVENT_ARCHIVE_CREATED", result="SUCCESS",
                          message="Просроченные события перемещены в зашифрованный архив.",
                          details={"file_name": archive.name, "events": count, "days": days})


def create_application_backup(run_id: str, caller: UserSession | None = None) -> Path:
    if caller is not None:
        BackupService._assert_admin(caller)
    directory = BackupService._get_backup_directory()
    path = directory / f"application_{run_id}.phbapp"
    if FROZEN:
        files = [Path(sys.executable).resolve()]
    else:
        files = [APP_DIR / name for name in ("main.py", "requirements.txt", "PharmacyIS.spec", ".env.example")]
        for part, pattern in (("app", "*.py"), ("bot", "*.py"), ("db", "*.sql"), ("config", "logging.json")):
            files.extend(sorted((APP_DIR / part).rglob(pattern)))
    with encrypted_writer(path, b"A") as output, ZipFile(output, "w", compression=ZIP_DEFLATED) as archive:
        for file in files:
            if file.is_file() and file.resolve().is_relative_to(APP_DIR):
                archive.write(file, file.relative_to(APP_DIR))
    log_event("BACKUP", "APP_BACKUP_CREATED", result="SUCCESS", user=caller,
              message="Создана зашифрованная копия приложения.", details={"file_name": path.name})
    return path


def run_due_backups() -> None:
    if not _settings_path().is_file():
        return
    with _worker_lock() as acquired:
        if not acquired:
            return
        settings = read_schedule()
        for job, entry in settings.items():
            now = datetime.now(timezone.utc)
            if now.timestamp() < entry["due"]:
                continue
            run_id = entry.setdefault("run_id", now.strftime("%Y%m%dT%H%M%SZ") + "_" + uuid4().hex[:8])
            _write_schedule(settings)
            failed = False
            try:
                directory = BackupService._get_backup_directory()
                for part in BACKUP_JOBS[job]:
                    suffix = "phbdb" if part == "database" else "phbapp"
                    if (directory / f"{part}_{run_id}.{suffix}").is_file():
                        continue
                    if part == "database":
                        BackupService.create_scheduled_backup(run_id)
                    else:
                        create_application_backup(run_id)
            except Exception as exc:
                failed = True
                log_event("BACKUP", "AUTO_BACKUP_FAILED", "ERROR", "FAILURE", message="Автоматическая копия не завершена.",
                          details={"scope": job, "run_id": run_id, "error_type": type(exc).__name__})
            if failed:
                entry["due"] = now.timestamp() + 300
            else:
                entry.pop("run_id", None)
                entry["due"] = now.timestamp() + entry["hours"] * 3600
            _write_schedule(settings)


def run_maintenance() -> None:
    flush_fallback_events()
    run_sql_audit_import()
    try:
        run_event_retention()
    except (OSError, ValueError, KeyError, TypeError, ServiceError) as exc:
        logger.error("Не удалось прочитать или сохранить настройки срока хранения журнала: %s", type(exc).__name__)
    run_due_backups()


def run_sql_audit_import() -> None:
    last_successful = None
    error_type = None
    try:
        for _ in range(10):
            imported = import_sql_audit()
            if imported is None:
                break
            last_successful = datetime.now(timezone.utc)
            if imported < BATCH_SIZE:
                break
    except Exception as exc:
        error_type = type(exc).__name__

    if last_successful is None and error_type is None:
        return
    try:
        changed = update_import_status(failed=error_type is not None, successful_at=last_successful)
    except (OSError, sqlite3.Error) as exc:
        logger.error("Не удалось сохранить статус SQL Server Audit: %s", type(exc).__name__)
        return
    if changed and error_type is not None:
        log_event("SYSTEM", "SQL_AUDIT_IMPORT_FAILED", "WARNING", "FAILURE",
                  message="Не удалось импортировать SQL Server Audit.", details={"error_type": error_type})
    elif changed:
        log_event("SYSTEM", "SQL_AUDIT_IMPORT_RECOVERED", result="SUCCESS",
                  message="Импорт SQL Server Audit восстановлен.")


@contextmanager
def maintenance_worker():
    stopped = Event()

    def loop() -> None:
        while not stopped.is_set():
            try:
                run_maintenance()
            except Exception:
                logger.exception("Ошибка фонового обслуживания.")
            stopped.wait(30)

    worker = Thread(target=loop, name="PharmacyMaintenance", daemon=True)
    worker.start()
    try:
        yield
    finally:
        stopped.set()
        worker.join()
