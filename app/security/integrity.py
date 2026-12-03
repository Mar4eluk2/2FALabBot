"""
Подсистема обеспечения и контроля целостности ИС «Аптека».
Реализует:
- Контроль неизменности критических файлов ПО (SHA-256 манифест);
- Контроль непрерывности последовательности log_id в журнале dbo.EventLog;
- Аудит результатов проверки (INTEGRITY_CHECK_OK, INTEGRITY_VIOLATION, INTEGRITY_BASELINE_UPDATED).
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from app.db.connection import get_cursor
from app.services import AccessDeniedError, UserSession
from app.services.event_log_service import log_event

MANIFEST_REL_PATH = Path("config/integrity_manifest.json")


def _get_base_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent.parent


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def collect_monitored_files(base_dir: Path | None = None) -> list[Path]:
    """Собирает перечень критических файлов ИС для контроля целостности."""
    root = base_dir or _get_base_dir()
    files: list[Path] = []

    if getattr(sys, "frozen", False):
        exe_path = Path(sys.executable).resolve()
        if exe_path.is_file():
            files.append(exe_path)
        cfg = root / "config" / "logging.json"
        if cfg.is_file():
            files.append(cfg)
        return files

    for rel in ("main.py", "config/logging.json"):
        p = root / rel
        if p.is_file():
            files.append(p)

    for folder, pattern in (("app", "*.py"), ("bot", "*.py"), ("db", "*.sql")):
        d = root / folder
        if d.is_dir():
            files.extend(sorted(d.rglob(pattern)))

    return files


def compute_hashes(base_dir: Path | None = None) -> dict[str, str]:
    """Вычисляет SHA-256 для всех контролируемых файлов."""
    root = base_dir or _get_base_dir()
    hashes: dict[str, str] = {}
    for p in collect_monitored_files(root):
        try:
            rel = str(p.resolve().relative_to(root.resolve())).replace("\\", "/")
        except ValueError:
            rel = p.name
        hashes[rel] = _sha256_file(p)
    return hashes


def update_integrity_manifest(caller: UserSession | None = None) -> int:
    """Создает или обновляет эталонный манифест контрольных сумм SHA-256."""
    if caller is not None and caller.role_name != "admin":
        raise AccessDeniedError("Обновление эталона целостности разрешено только администратору.")

    root = _get_base_dir()
    manifest_path = root / MANIFEST_REL_PATH
    manifest_path.parent.mkdir(parents=True, exist_ok=True)

    hashes = compute_hashes(root)
    payload = {"algorithm": "SHA-256", "files": hashes}
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2, sort_keys=True)

    log_event(
        category="SYSTEM",
        event_code="INTEGRITY_BASELINE_UPDATED",
        level="INFO",
        result="SUCCESS",
        user=caller,
        message=f"Обновлен эталон целостности ПО ({len(hashes)} файлов, SHA-256)",
        details={"file_count": len(hashes)},
    )
    return len(hashes)


def verify_event_log_sequence() -> dict[str, Any]:
    """Проверяет отсутствие разрывов в последовательности log_id таблицы dbo.EventLog."""
    try:
        with get_cursor(skip_log=True) as cursor:
            cursor.execute("SELECT COUNT(*), MIN(log_id), MAX(log_id) FROM dbo.EventLog;")
            cnt, min_id, max_id = cursor.fetchone()
            if not cnt or min_id is None or max_id is None:
                return {"ok": True, "count": 0, "gaps": 0}
            expected = max_id - min_id + 1
            gaps = max(0, int(expected) - int(cnt))
            return {"ok": gaps == 0, "count": int(cnt), "min_id": int(min_id), "max_id": int(max_id), "gaps": gaps}
    except Exception as e:
        return {"ok": False, "error_type": type(e).__name__, "gaps": -1}


def verify_integrity(caller: UserSession | None = None) -> tuple[bool, dict[str, Any]]:
    """
    Проверяет целостность файлов ПО по SHA-256 и непрерывность журнала EventLog.
    Если эталонный манифест еще не создан, формирует его автоматически.
    """
    root = _get_base_dir()
    manifest_path = root / MANIFEST_REL_PATH

    if not manifest_path.is_file():
        count = update_integrity_manifest(caller=caller)
        seq_info = verify_event_log_sequence()
        return True, {
            "baseline_created": True,
            "checked_files": count,
            "modified": [],
            "missing": [],
            "added": [],
            "event_log_sequence": seq_info,
        }

    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    expected: dict[str, str] = manifest.get("files", {})
    actual = compute_hashes(root)

    modified = [k for k, v in expected.items() if k in actual and actual[k] != v]
    missing = [k for k in expected if k not in actual]
    added = [k for k in actual if k not in expected]
    seq_info = verify_event_log_sequence()

    files_ok = not modified and not missing
    # Разрывы IDENTITY в SQL Server возможны штатно (при rollback или перезапуске),
    # поэтому в статус нарушения выносим именно подмену/удаление контролируемых файлов.
    is_ok = files_ok

    report = {
        "baseline_created": False,
        "checked_files": len(actual),
        "modified": modified,
        "missing": missing,
        "added": added,
        "event_log_sequence": seq_info,
    }

    if is_ok:
        log_event(
            category="SYSTEM",
            event_code="INTEGRITY_CHECK_OK",
            level="INFO",
            result="SUCCESS",
            user=caller,
            message=f"Проверка целостности файлов ПО пройдена ({len(actual)} файлов).",
            details={"checked_files": len(actual)},
        )
    else:
        log_event(
            category="SYSTEM",
            event_code="INTEGRITY_VIOLATION",
            level="CRITICAL",
            result="FAILURE",
            user=caller,
            message=(
                f"Нарушение целостности! Изменено: {len(modified)}, "
                f"удалено: {len(missing)}"
            ),
            details={"modified": modified, "missing": missing, "added": added},
        )

    if not seq_info["ok"]:
        failed = "error_type" in seq_info
        log_event("SYSTEM", "EVENT_LOG_CHECK_FAILED" if failed else "EVENT_LOG_SEQUENCE_GAPS",
                  "WARNING" if failed else "INFO",
                  "FAILURE" if failed else None, user=caller, details=seq_info,
                  message="Не удалось проверить последовательность журнала." if failed
                  else "В нумерации событий есть пропуски. Они возможны после архивирования и отката транзакций.")
    return is_ok, report
