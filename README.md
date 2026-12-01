# Информационная система «Аптека» с многофакторной аутентификацией, аудитом в БД и резервным копированием

Учебный лабораторный проект по дисциплине **«Проектирование систем защиты информации»** (Лабораторные работы № 1–4).

Система реализует комплексную модель информационной безопасности:
- **Многофакторная аутентификация (2FA)**: первый фактор — пароль (хеширование **Argon2id**), второй фактор — подтверждение через **Telegram-бота** (инлайн-кнопки «✅ Это я» / «❌ Не я», TTL 2 минуты);
- **Федеративная аутентификация**: вход через **Google OAuth 2.0** (InstalledAppFlow, валидация ID-токена);
- **Политика парольной защиты**: длина ≥ 12 символов, регистры, цифры, специальные символы, запрет на содержание логина, проверка по словарю распространенных паролей;
- **Защита от перебора паролей (Brute-Force)**: блокировка учетной записи на 5 минут при 5 неверных попытках ввода пароля;
- **Безопасное восстановление доступа**: сброс пароля одноразовым кодом в Telegram (TTL 5 минут) и восстановление логина через бота без раскрытия информации о существовании пользователей в БД (CWE-204);
- **Ролевое разграничение доступа (RBAC)**: роли `admin`, `pharmacist`, `reader` на уровне СУБД (представление `v_user_accounts`, GRANT/DENY) и в сервисном слое приложения;
- **Централизованный журнал событий в БД (`dbo.EventLog`)**:
  - Все события приложения и Telegram-бота хранятся в БД (время в UTC, отображение в местном времени);
  - **Append-Only защита**: приложению разрешен только `INSERT`, а `UPDATE` и `DELETE` запрещены (`DENY`) на уровне СУБД;
  - **Отказоустойчивость**: при сбое БД события буферизуются в оперативной памяти (до 1000 записей) и в аварийном файле `logs/fallback_events.jsonl` с последующим автоматическим сбросом в БД;
  - **Маскирование секретов**: пароли, токены, хеши, коды 2FA заменяются на `******` в поле `details`;
  - **DatabaseLogHandler**: перехват стандартных сообщений Python logging, `sys.excepthook` и GUI callbacks;
- **Просмотр журнала** доступен администратору. Поддерживаются фильтры, сортировка и постраничный просмотр.
- **SQL Server Audit** фиксирует доступ к данным, изменение строк и структуры таблиц, в том числе из SSMS. В журнал приложения попадают метаданные операций.
- **Зашифрованные резервные копии** базы, журнала событий и приложения. Поддерживаются совместное и раздельные расписания для базы и приложения.

- **Корректная обработка кириллицы**: поддержка Unicode во всех T-SQL скриптах (`UTF-8 с BOM`), префиксы `N'...'`, настройка pyodbc (`setdecoding`, `setencoding`).

---

## 📁 Структура проекта

```
d:/Other/2FALabBot/
├── .env.example                # Шаблон конфигурации окружения
├── requirements.txt            # Зависимости Python
├── README.md                   # Руководство по развертыванию и проверке
├── PharmacyIS.spec             # Спецификация сборки PyInstaller
│
├── config/
│   └── logging.json            # Конфигурация логирования (файловые логи отключены по умолчанию)
│
├── logs/                       # Каталог аварийных логов (fallback_events.jsonl)
├── backups/                    # Каталог зашифрованных резервных копий
│
├── db/                         # Идемпотентные скрипты T-SQL (UTF-8 с BOM)
│   ├── 01_create_db.sql        # Создание базы данных PharmacyAuthDB
│   ├── 02_tables.sql           # Схема таблиц предметной области и безопасности
│   ├── 03_functions.sql        # Функции: остаток лекарств, сумма чека, просроченные партии
│   ├── 04_procedures.sql       # Хранимые процедуры: продажа, пополнение склада, модерация
│   ├── 05_seed.sql             # Первичное наполнение (22 препарата, категории, поставщики)
│   ├── 06_roles_permissions.sql# Роли БД, представление v_user_accounts, права
│   ├── 07_drop_confidential_files.sql # Удаление таблицы ConfidentialFiles
│   ├── 08_fix_cyrillic_seed.sql# Исправление кодировки кириллицы в справочниках
│   ├── 09_event_log.sql        # Таблица EventLog, индексы, DENY UPDATE/DELETE, миграция
│   ├── 10_backup_history.sql   # История резервных копий
│   ├── 11_fix_google_email_unique.sql
│   ├── 12_event_log_upgrade.sql # Обновление EventLog и перенос истории
│   └── 13_sql_audit.sql         # SQL Server Audit
│
├── docs/
│   ├── events.md               # Исчерпывающий реестр кодов событий (EVENT_CODE)
│   └── lab3_report.md          # Отчёт по лабораторной работе № 3
│
├── app/                        # Десктопное приложение (CustomTkinter)
│   ├── __init__.py
│   ├── __main__.py             # Точка входа GUI: python -m app
│   ├── config.py               # Загрузка и валидация .env
│   ├── create_admin.py         # Создание администратора: python -m app.create_admin
│   │
│   ├── logging_/               # Подсистема протоколирования (DatabaseLogHandler)
│   │   ├── __init__.py         # Инициализация, setup_logging(), фасады событий
│   │   ├── formatters.py       # StructuredLineFormatter (однострочный, CRLF-фильтр)
│   │   └── filters.py          # SecretMaskingFilter (маскирование паролей и токенов)
│   │
│   ├── db/                     # Слой доступа к БД
│   │   ├── connection.py       # Менеджер соединений pyodbc с UTF-16LE / UTF-8
│   │   └── audit.py            # Журналирование безопасности (EventLog)
│   │
│   ├── security/               # Механизмы защиты информации
│   │   ├── hashing.py          # Хеширование Argon2id
│   │   ├── passwords.py        # Валидатор сложности паролей и черный список
│   │   └── tokens.py           # Генерация одноразовых токенов (CSPRNG, TTL)
│   │
│   ├── services/               # Бизнес-логика и сервисы безопасности (RBAC)
│   │   ├── auth_service.py     # Логин, 2FA-челленджи, регистрация
│   │   ├── oauth_service.py    # Google OAuth 2.0 (детальные причины неудач)
│   │   ├── recovery_service.py # Восстановление пароля и логина
│   │   ├── user_service.py     # Администрирование пользователей и ролей
│   │   ├── pharmacy_service.py # Лекарства, партии, продажи, аудит операций
│   │   ├── event_log_service.py# Чтение, фильтрация, пагинация, fallback EventLog
│   │   ├── event_backup.py     # Резервное копирование журнала событий
│   │   ├── backup_schedule.py  # Автоматическое расписание
│   │   ├── sql_audit.py        # Перенос SQL-аудита в журнал событий
│   │   └── backup_service.py   # BACKUP, RESTORE VERIFYONLY, RESTORE DATABASE
│   │
│   └── ui/                     # Презентационный слой CustomTkinter
│       ├── auth_window.py      # Окно аутентификации и регистрации
│       ├── two_factor_dialog.py# Модальное окно ожидания 2FA с таймером 120 с
│       ├── recovery_dialog.py  # Диалог восстановления пароля и логина
│       ├── main_window.py      # Главное рабочее окно с ролевыми вкладками
│       └── tabs/
│           ├── admin_tab.py    # Управление учетными записями пользователей
│           ├── event_log_tab.py# Просмотр журнала, пагинация, фильтры, экспорт
│           ├── backup_tab.py   # Резервное копирование и восстановление базы
│           ├── pharmacist_tab.py# Препараты, склад, оформление продаж
│           ├── reader_tab.py   # Реестр аккаунтов (только чтение v_user_accounts)
│           └── profile_tab.py  # Профиль пользователя (Google OAuth, Telegram)
│
├── bot/                        # Telegram-бот для 2FA (отдельный процесс)
│   ├── __init__.py
│   └── main.py                 # Точка входа бота: python -m bot.main
│
└── tests/                      # Автоматизированный тестовый набор pytest
    ├── test_cyrillic.py
    ├── test_event_log.py
    ├── test_backup.py
    ├── test_hashing.py
    ├── test_logging.py
    ├── test_password_policy.py
    ├── test_rbac.py
    └── test_tokens.py
```

---

## 🚀 Порядок развертывания

### 1. Подготовка базы данных в MS SQL Server
Скрипты выполняются по порядку в среде **SQL Server Management Studio (SSMS)** или через консольную утилиту `sqlcmd` (обязательно с флагом кодировки `-f 65001`):

```powershell
sqlcmd -S localhost\SQLEXPRESS -E -f 65001 -i db/01_create_db.sql
sqlcmd -S localhost\SQLEXPRESS -E -f 65001 -i db/02_tables.sql
sqlcmd -S localhost\SQLEXPRESS -E -f 65001 -i db/03_functions.sql
sqlcmd -S localhost\SQLEXPRESS -E -f 65001 -i db/04_procedures.sql
sqlcmd -S localhost\SQLEXPRESS -E -f 65001 -i db/05_seed.sql
sqlcmd -S localhost\SQLEXPRESS -E -f 65001 -i db/06_roles_permissions.sql
sqlcmd -S localhost\SQLEXPRESS -E -f 65001 -i db/07_drop_confidential_files.sql
sqlcmd -S localhost\SQLEXPRESS -E -f 65001 -i db/08_fix_cyrillic_seed.sql
sqlcmd -S localhost\SQLEXPRESS -E -f 65001 -i db/09_event_log.sql
sqlcmd -S localhost\SQLEXPRESS -E -f 65001 -i db/10_backup_history.sql
sqlcmd -S localhost\SQLEXPRESS -E -f 65001 -b -i db/11_fix_google_email_unique.sql
sqlcmd -S localhost\SQLEXPRESS -E -f 65001 -b -i db/12_event_log_upgrade.sql
sqlcmd -S localhost\SQLEXPRESS -E -f 65001 -b -i db/13_sql_audit.sql
```

### 2. Настройка файла переменных окружения `.env`
Скопируйте шаблон `.env.example` в `.env` и настройте параметры подключения:

```ini
DB_DRIVER={ODBC Driver 17 for SQL Server}
DB_SERVER=localhost\SQLEXPRESS
DB_NAME=PharmacyAuthDB
DB_TRUSTED_CONNECTION=yes
DB_ENCRYPT=no
DB_TRUST_SERVER_CERTIFICATE=yes

# Каталог резервных копий (по умолчанию папка backups)
BACKUP_DIR=backups

# Отдельная строка подключения администратора для BACKUP/RESTORE (опционально)
SQL_ADMIN_CONNECTION=

# Токен Telegram-бота
TELEGRAM_BOT_TOKEN=123456789:ABCDEF...

# Google OAuth 2.0
GOOGLE_CLIENT_ID=your_id.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=your_secret
```

### 3. Установка зависимостей и запуск
```powershell
# Активация виртуального окружения
.venv\Scripts\Activate.ps1

# Установка зависимостей
pip install -r requirements.txt

# Создание начального администратора
python -m app.create_admin

# Запуск приложения и Telegram-бота
python main.py
```

### 4. Запуск автоматизированных тестов
```powershell
pytest -v
```

---

## Резервное копирование и журнал событий

Вкладка «Резервные копии» доступна администратору.

- `.phbdb` — полная копия базы с контрольными суммами SQL Server. Для проверки и восстановления приложение поддерживает также существующие полные `.bak` с `CHECKSUM`.
- `.phbevents` — копия журнала. Восстановление по паролю администратора добавляет отсутствующие события и сохраняет текущие. Перед восстановлением всей базы программа делает страховочные зашифрованные копии базы и журнала.
- `.phbapp` — архив приложения. Сборка сохраняет EXE, запуск из исходников сохраняет файлы программы и SQL-скрипты. Реальный `.env`, ключи, данные базы и рабочие логи в архив приложения не входят.
- В «Расписании автобэкапов» можно указать один интервал для совместной копии или отдельные интервалы для базы и приложения. Задача Windows проверяет расписание каждые пять минут, пока пользователь Windows вошёл в систему. Если срок наступил при выключенном компьютере, копия выполняется после следующего входа.
- Архивы защищены AES-256-GCM. По умолчанию копии открываются из того же профиля Windows с ключом DPAPI. Для восстановления на другом компьютере настройте переносимый `BACKUP_ENCRYPTION_KEY` **до** создания копий и храните ключ отдельно. Формат ключа — 32 случайных байта в Base64.

При необходимости архив приложения можно распаковать в ZIP командой:

```powershell
.\PharmacyIS.exe --unpack-app-backup "application_….phbapp" "application.zip"
```

На установленной базе для обновления выполните последовательно `db/12_event_log_upgrade.sql`, `db/04_procedures.sql` и `db/13_sql_audit.sql`. Запускайте SQL-скрипты отдельными командами `sqlcmd -b -f 65001 -i …`. Создание SQL Server Audit требует серверного разрешения `ALTER ANY SERVER AUDIT` или прав `sysadmin`. Чтение аудита выполняется через `SQL_ADMIN_CONNECTION` либо через основное подключение, если оно имеет необходимые права.

SQL Server сохраняет собственные файлы аудита в каталоге журнала экземпляра. Приложение переносит метаданные в `dbo.EventLog` примерно раз в 30 секунд при открытой программе, либо при запуске фоновой задачи. Операции помечаются источником `sql`. Аудит SQL показывает попытку и результат проверки разрешений. Для SQL-транзакций это отдельный факт от фиксации данных.
