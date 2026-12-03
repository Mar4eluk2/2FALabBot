"""
Тесты разграничения доступа по ролям (RBAC) на уровне сервисов:
- Проверка, что роль 'reader' не может вызывать операции администратора и фармацевта;
- Проверка, что роль 'pharmacist' не может управлять учетными записями и смотреть аудит;
- Проверка прав администратора на вызовы сервисов.
"""

from __future__ import annotations

import datetime
import pytest
from app.services import AccessDeniedError, UserSession
from app.services.user_service import UserService
from app.services.pharmacy_service import PharmacyService
from app.services.event_log_service import EventLogService


def test_reader_cannot_approve_users(reader_session: UserSession):
    with pytest.raises(AccessDeniedError, match="требуются права администратора"):
        UserService.approve_user(reader_session, target_user_id=10)


def test_reader_cannot_change_role(reader_session: UserSession):
    with pytest.raises(AccessDeniedError, match="требуются права администратора"):
        UserService.change_user_role(reader_session, target_user_id=10, new_role_name="admin")


def test_reader_cannot_unlink_telegram(reader_session: UserSession):
    with pytest.raises(AccessDeniedError, match="требуются права администратора"):
        UserService.unlink_telegram(reader_session, target_user_id=10)


def test_reader_cannot_view_audit_logs(reader_session: UserSession):
    with pytest.raises(AccessDeniedError, match="требуются права администратора"):
        EventLogService.query_events(reader_session)


def test_reader_cannot_access_pharmacy_stock(reader_session: UserSession):
    with pytest.raises(AccessDeniedError, match="не имеет доступа"):
        PharmacyService.list_medicines(reader_session)


def test_reader_cannot_process_sale(reader_session: UserSession):
    with pytest.raises(AccessDeniedError, match="разрешена только фармацевтам"):
        PharmacyService.process_sale(reader_session, batch_id=1, quantity=1)


def test_reader_cannot_restock(reader_session: UserSession):
    with pytest.raises(AccessDeniedError, match="разрешено только фармацевтам"):
        PharmacyService.restock_batch(
            reader_session,
            medicine_id=1,
            supplier_id=1,
            batch_number="B1",
            quantity=10,
            unit_price=100.0,
            manufacture_date=datetime.date.today(),
            expiry_date=datetime.date.today(),
        )


def test_pharmacist_cannot_manage_users(pharmacist_session: UserSession):
    with pytest.raises(AccessDeniedError, match="требуются права администратора"):
        UserService.approve_user(pharmacist_session, target_user_id=5)

    with pytest.raises(AccessDeniedError, match="не имеет доступа к просмотру"):
        UserService.list_users(pharmacist_session)

    with pytest.raises(AccessDeniedError, match="требуются права администратора"):
        EventLogService.query_events(pharmacist_session)


def test_admin_has_full_service_assertions(admin_session: UserSession):
    # Успешное прохождение проверок утверждений без исключений
    UserService._assert_admin(admin_session)
    PharmacyService._assert_pharmacist_or_admin(admin_session)
