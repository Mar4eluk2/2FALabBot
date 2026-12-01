"""
Сервис аудита событий информационной безопасности.
Интегрирован с подсистемой централизованного логирования EventLog.
Все события записываются исключительно через параметризованные запросы.
КРИТИЧЕСКОЕ ТРЕБОВАНИЕ: Пароли, токены и одноразовые коды НИКОГДА не сохраняются в логах.
"""

from __future__ import annotations

from app.services.event_log_service import log_event

class AuditLogger:
    @staticmethod
    def log(
        event_type: str,
        status: str,
        details: str | None = None,
        user_id: int | None = None,
        user_login: str | None = None,
        ip_address: str | None = None,
    ) -> None:
        """
        Записывает событие безопасности в EventLog.
        """
        cat = "SYSTEM"
        evt_upper = (event_type or "").upper()
        if any(w in evt_upper for w in ("LOGIN", "REGISTER", "PASSWORD", "2FA", "TG", "GOOGLE", "RECOVERY", "AUTH")):
            cat = "AUTH"
        elif any(w in evt_upper for w in ("ACCESS", "ROLE", "BLOCK", "DENIED")):
            cat = "ACCESS"
        elif any(w in evt_upper for w in ("BACKUP", "RESTORE", "EXPORT", "REPORT")):
            cat = "BACKUP"
        elif any(w in evt_upper for w in ("SALE", "STOCK", "MEDICINE", "BATCH", "CUSTOMER", "SUPPLIER")):
            cat = "DATA"

        level = "INFO"
        res = "SUCCESS"
        if status in ("WARNING", "BLOCKED", "DENIED"):
            level = "WARNING"
            res = "FAILURE"
        elif status in ("FAILED", "FAILURE", "ERROR"):
            level = "ERROR"
            res = "FAILURE"
        elif status == "CRITICAL":
            level = "CRITICAL"
            res = "FAILURE"

        method = "password"
        if "GOOGLE" in evt_upper:
            method = "google"
        elif "TG" in evt_upper or "TELEGRAM" in evt_upper:
            method = "telegram"

        log_event(
            category=cat,
            event_code=event_type,
            level=level,
            result=res,
            user=user_id or user_login,
            actor_login=user_login,
            auth_method=method,
            message=details or event_type,
            details={"details": details, "ip_address": ip_address} if (details or ip_address) else None,
        )
