"""
Тесты дополнительных подсистем СЗИ:
- Контроль целостности (SHA-256 манифест, обнаружение модификации, проверка последовательности EventLog);
- PAM и удаление пользователей (RBAC, запрет удаления себя и последнего admin);
- Мини-SIEM (анализ инцидентов ИБ);
- DLP (маскирование телефонов для роли pharmacist).
"""

from __future__ import annotations

from pathlib import Path
import tempfile
import pytest

from app.security import integrity
from app.services import AccessDeniedError, ServiceError, UserSession
from app.services.event_log_service import EventLogService
from app.services.pharmacy_service import PharmacyService
from app.services.user_service import UserService


def test_integrity_check_and_tamper_detection(monkeypatch):
    """Проверяет создание SHA-256 эталона и обнаружение модификации файла."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "config").mkdir()
        (root / "app").mkdir()
        target_file = root / "main.py"
        target_file.write_text("print('secure')\n", encoding="utf-8")

        monkeypatch.setattr(integrity, "_get_base_dir", lambda: root)
        monkeypatch.setattr(integrity, "verify_event_log_sequence", lambda: {"ok": True, "gaps": 0})

        # 1. Первый вызов создает эталон
        ok1, rep1 = integrity.verify_integrity()
        assert ok1 is True
        assert rep1["baseline_created"] is True
        assert rep1["checked_files"] >= 1

        # 2. Повторный вызов подтверждает целостность
        ok2, rep2 = integrity.verify_integrity()
        assert ok2 is True
        assert rep2["modified"] == []

        # 3. Несанкционированная модификация файла должна быть обнаружена
        target_file.write_text("print('tampered!')\n", encoding="utf-8")
        ok3, rep3 = integrity.verify_integrity()
        assert ok3 is False
        assert "main.py" in rep3["modified"]


def test_delete_user_rbac_and_self_protection():
    """Проверяет RBAC и запрет самоудаления в UserService.delete_user."""
    pharm = UserSession(2, "Фармацевт", "pharmacist", "pharmacist", "approved")
    admin = UserSession(1, "Админ", "Mar4eluk", "admin", "approved")

    with pytest.raises(AccessDeniedError):
        UserService.delete_user(pharm, target_user_id=999)

    with pytest.raises(ServiceError, match="собственную"):
        UserService.delete_user(admin, target_user_id=1)


def test_mini_siem_incidents_detection(sql_server):
    """Проверяет работу детектора инцидентов и ограничение прав admin."""
    pharm = UserSession(2, "Фармацевт", "pharmacist", "pharmacist", "approved")
    admin = UserSession(1, "Админ", "Mar4eluk", "admin", "approved")

    with pytest.raises(AccessDeniedError):
        EventLogService.detect_security_incidents(pharm)

    res = EventLogService.detect_security_incidents(admin, hours=24)
    assert "locked_count" in res
    assert "access_denied_count" in res
    assert "critical_count" in res
    assert isinstance(res["bruteforce_suspects"], list)


def test_dlp_phone_masking_for_pharmacist(sql_server):
    """Проверяет DLP-маскирование телефонов покупателей для не-администраторов."""
    pharm = UserSession(2, "Фармацевт", "pharmacist", "pharmacist", "approved")
    admin = UserSession(1, "Админ", "Mar4eluk", "admin", "approved")

    cust_pharm = PharmacyService.list_customers(pharm)
    cust_admin = PharmacyService.list_customers(admin)

    assert len(cust_pharm) > 0
    assert "***-**-" in cust_pharm[0]["phone"]
    assert "***-**-" not in cust_admin[0]["phone"]

