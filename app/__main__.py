"""
Точка входа десктопного приложения ИС «Аптека».
Запуск: python -m app
"""

import sys
from app.ui.auth_window import run_app
from app.services.backup_schedule import maintenance_worker

if __name__ == "__main__":
    try:
        with maintenance_worker():
            run_app()
    except (KeyboardInterrupt, SystemExit):
        sys.exit(0)
