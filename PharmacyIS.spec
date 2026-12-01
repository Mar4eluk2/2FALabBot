# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_all, collect_data_files

datas = []
binaries = []
hiddenimports = []

# Основные зависимости
tmp_ret = collect_all('customtkinter')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]

tmp_ret = collect_all('pyodbc')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]

tmp_ret = collect_all('argon2')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]

# google-auth и зависимости (нужны для Google OAuth)
tmp_ret = collect_all('google')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]

tmp_ret = collect_all('google_auth_oauthlib')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]

tmp_ret = collect_all('googleapiclient')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]

# cryptography нужна как транзитивная зависимость google-auth
tmp_ret = collect_all('cryptography')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]

# python-telegram-bot
tmp_ret = collect_all('telegram')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]

# Файл конфигурации логирования — включаем в exe
datas += [('config/logging.json', 'config')]
datas += [(name, 'db') for name in ('db/04_procedures.sql', 'db/09_event_log.sql', 'db/12_event_log_upgrade.sql', 'db/13_sql_audit.sql')]

# Явные hiddenimports для динамически импортируемых модулей
hiddenimports += [
    'app.logging_',
    'app.logging_.formatters',
    'app.logging_.filters',
    'app.db.connection',
    'app.services.auth_service',
    'app.services.user_service',
    'app.services.pharmacy_service',
    'app.services.oauth_service',
    'app.services.recovery_service',
    'app.services.event_log_service',
    'app.services.backup_service',
    'app.security.integrity',
    'app.ui.tabs.event_log_tab',
    'app.ui.tabs.backup_tab',
    'app.create_admin',
    'bot.main',
    'logging.handlers',
    'asyncio',
    'httpx',
    'httpcore',
    'anyio',
    'certifi',
]

a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='PharmacyIS',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
