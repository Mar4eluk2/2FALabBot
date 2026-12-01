"""Форматирование значений для интерфейса."""

import datetime
from typing import Any


def utc_to_local_str(dt: Any) -> str:
    """Преобразует UTC datetime в строковое представление локального времени."""
    if not dt:
        return ""
    if isinstance(dt, datetime.datetime):
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        local_dt = dt.astimezone()
        return local_dt.strftime("%Y-%m-%d %H:%M:%S")
    return str(dt)
