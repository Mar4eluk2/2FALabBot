"""
Модуль конфигурации приложения.
Загружает переменные окружения из .env и валидирует их наличие.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
import sys
from pathlib import Path
from dotenv import load_dotenv

# Загрузка .env (учитывает режим PyInstaller .exe)
if getattr(sys, "frozen", False):
    EXE_DIR = Path(sys.executable).resolve().parent
    ENV_CANDIDATES = [
        EXE_DIR / ".env",
        Path.cwd() / ".env",
    ]
else:
    BASE_DIR = Path(__file__).resolve().parent.parent
    ENV_CANDIDATES = [
        BASE_DIR / ".env",
        Path.cwd() / ".env",
    ]

for env_file in ENV_CANDIDATES:
    if env_file.exists():
        load_dotenv(dotenv_path=env_file)
        break
else:
    load_dotenv()


@dataclass(frozen=True)
class AppConfig:
    # MS SQL Server
    db_driver: str
    db_server: str
    db_name: str
    db_trusted_connection: bool
    db_user: str | None
    db_password: str | None
    db_encrypt: str
    db_trust_server_certificate: str

    # Резервное копирование и администрирование СУБД
    backup_dir: str
    sql_admin_connection: str | None

    # Telegram Bot
    telegram_bot_token: str | None
    telegram_proxy: str | None

    # Google OAuth
    google_client_id: str | None
    google_client_secret: str | None
    google_client_secret_file: str | None

    @classmethod
    def load(cls) -> AppConfig:
        db_driver = os.getenv("DB_DRIVER", "{ODBC Driver 17 for SQL Server}")
        db_server = os.getenv("DB_SERVER", "localhost")
        db_name = os.getenv("DB_NAME", "PharmacyAuthDB")
        db_trusted = os.getenv("DB_TRUSTED_CONNECTION", "yes").strip().lower() in ("yes", "true", "1")
        db_user = os.getenv("DB_USER") or None
        db_password = os.getenv("DB_PASSWORD") or None
        db_encrypt = os.getenv("DB_ENCRYPT", "no")
        db_trust_server_cert = os.getenv("DB_TRUST_SERVER_CERTIFICATE", "yes")

        # Каталог резервных копий (по умолчанию папка backups в корне проекта)
        app_dir = EXE_DIR if getattr(sys, "frozen", False) else BASE_DIR
        backup_dir = str((app_dir / os.getenv("BACKUP_DIR", "backups")).resolve())

        # Отдельная строка подключения администратора СУБД (для BACKUP/RESTORE)
        sql_admin_conn = os.getenv("SQL_ADMIN_CONNECTION") or None

        telegram_bot_token = os.getenv("TELEGRAM_BOT_TOKEN") or None
        telegram_proxy = os.getenv("TELEGRAM_PROXY") or os.getenv("HTTPS_PROXY") or None

        google_client_id = os.getenv("GOOGLE_CLIENT_ID") or None
        google_client_secret = os.getenv("GOOGLE_CLIENT_SECRET") or None
        google_client_secret_file = os.getenv("GOOGLE_CLIENT_SECRET_FILE") or None

        return cls(
            db_driver=db_driver,
            db_server=db_server,
            db_name=db_name,
            db_trusted_connection=db_trusted,
            db_user=db_user,
            db_password=db_password,
            db_encrypt=db_encrypt,
            db_trust_server_certificate=db_trust_server_cert,
            backup_dir=backup_dir,
            sql_admin_connection=sql_admin_conn,
            telegram_bot_token=telegram_bot_token,
            telegram_proxy=telegram_proxy,
            google_client_id=google_client_id,
            google_client_secret=google_client_secret,
            google_client_secret_file=google_client_secret_file,
        )

    def get_odbc_connection_string(self, database: str | None = None, application_name: str = "PharmacyIS") -> str:
        """Формирует безопасную строку подключения ODBC к MS SQL Server."""
        target_db = database or self.db_name
        parts = [
            f"DRIVER={self.db_driver}",
            f"SERVER={self.db_server}",
            f"DATABASE={target_db}",
            f"APP={application_name}",
        ]

        if self.db_trusted_connection:
            parts.append("Trusted_Connection=yes")
        else:
            if self.db_user:
                parts.append(f"UID={self.db_user}")
            if self.db_password:
                parts.append(f"PWD={self.db_password}")

        parts.append(f"Encrypt={self.db_encrypt}")
        parts.append(f"TrustServerCertificate={self.db_trust_server_certificate}")

        return ";".join(parts)

    def get_admin_connection_string(self, database: str = "master", application_name: str = "PharmacyIS") -> str:
        """
        Возвращает строку подключения администратора для операций BACKUP/RESTORE.
        Если задана SQL_ADMIN_CONNECTION, использует её.
        Иначе формирует строку к системной базе master.
        """
        if self.sql_admin_connection:
            return self.sql_admin_connection.rstrip(";") + f";APP={application_name}"
        return self.get_odbc_connection_string(database=database, application_name=application_name)


# Синглтон конфигурации
config = AppConfig.load()
