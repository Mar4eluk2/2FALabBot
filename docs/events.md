# Документация подсистемы журналирования событий безопасности ИС «Аптека»

## 1. Архитектура и принципы протоколирования
Подсистема протоколирования ИС «Аптека» предназначена для непрерывного отслеживания функционирования системы, расследования инцидентов информационной безопасности и аудита действий пользователей в соответствии с требованиями регуляторов и методических рекомендаций.

### Ключевые принципы:
1. **Централизация в СУБД.** Бизнес-события приложения и Telegram-бота хранятся в `dbo.EventLog`. Диагностические сообщения ниже уровня WARNING остаются на уровне файлового логирования, если оно включено.
2. **Неизменяемость.** Приложение добавляет события через `dbo.sp_AppendEventLog`. Прикладным ролям запрещены `UPDATE` и `DELETE` в таблице журнала.
3. **Безопасность данных.** В записи включаются только поля, необходимые для аудита. Из текста и вложенного JSON перед сохранением удаляются распознаваемые секреты. Новые записи аудита карточек покупателей и поставщиков содержат идентификаторы и названия изменённых полей.
4. **Аварийная очередь.** При сбое БД событие атомарно сохраняется в `logs/event_queue/`. Буфер памяти на 1000 записей используется при недоступности файловой системы. Фоновая задача повторяет перенос, используя тот же `archive_id` и удаляя запись из очереди после коммита. Некорректные записи из старого `logs/fallback_events.jsonl` сохраняются в карантине.
5. **Восстановление.** Перед восстановлением БД журнал сохраняется в зашифрованном архиве. Записи из архива объединяются с восстановленными по `archive_id`.
6. **Срок хранения.** После включения автоархивирования фоновая задача переносит записи старше заданного числа суток в зашифрованные файлы `events_auto_*.phbevents`. Удаление в БД фиксируется после проверки содержимого архива. При повторной попытке тот же пакет использует существующий файл.
7. **Состояние импорта.** Время последнего успешного чтения SQL Server Audit сохраняется в профиле Windows даже при пустой партии и восстанавливается после перезапуска. Если следующий импорт завершится ошибкой, последнее успешное время сохраняется.
8. **Защита журнала от повторов.** События SQL-клиента `PharmacyIS` остаются в нативном SQL Server Audit. Прикладной журнал показывает события самого приложения. Для ручных SQL-клиентов повтор одного разрешённого чтения от того же клиента и пользователя в пределах минуты отображается одной записью. Ручные изменения и отказы доступа сохраняются отдельно.
9. **Диагностика Telegram.** Один экземпляр на токен получает обновления в пределах профиля Windows. При его завершении ожидающий экземпляр может продолжить опрос. Повторные предупреждения о конфликте, связи и лимите запросов записываются раз в пять минут для каждого типа.

---

## 2. Структура записи журнала (`dbo.EventLog`)

| Имя столбца | Тип данных | Описание |
|---|---|---|
| `log_id` | `BIGINT IDENTITY(1,1)` | Уникальный автоинкрементный идентификатор записи (PK) |
| `archive_id` | `UNIQUEIDENTIFIER` | Устойчивый идентификатор для повторной записи и восстановления |
| `event_time` | `DATETIME2(3)` | Метка точного времени фиксации события в UTC |
| `category` | `NVARCHAR(20)` | Категория события (`SYSTEM`, `AUTH`, `ACCESS`, `USER_ACTION`, `DATA`, `BACKUP`) |
| `level` | `NVARCHAR(10)` | Уровень важности (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`) |
| `event_code` | `NVARCHAR(50)` | Уникальный стандартизированный код типа события |
| `result` | `NVARCHAR(10)` | Итог выполнения операции (`SUCCESS`, `FAILURE` или `NULL`) |
| `user_id` | `INT NULL` | Идентификатор пользователя в системе (`dbo.Users.user_id`) |
| `actor_login` | `NVARCHAR(100) NULL` | Снимок логина инициатора, если он известен |
| `auth_method` | `NVARCHAR(20) NULL` | Способ входа (`password`, `telegram`, `google` или `NULL`) |
| `source` | `NVARCHAR(10)` | Источник события (`app`, `bot` или `sql`) |
| `host_name` | `NVARCHAR(100)` | Сетевое имя рабочей станции / хоста |
| `message` | `NVARCHAR(500)` | Очищенное текстовое описание события (до 500 символов, без CRLF) |
| `details` | `NVARCHAR(MAX) NULL` | Дополнительный контекст операции в формате валидного JSON |

---

## 3. Основные коды событий

### 3.1 Категория `SYSTEM` (Системные события и окружение)

| Event Code | Уровень | Result | Когда возникает | Поля в details (JSON) |
|---|---|---|---|---|
| `APP_START` | INFO | SUCCESS | Запуск клиентского десктопного приложения ИС «Аптека» | `{"version": "1.0", "pid": 1234}` |
| `APP_STOP` | INFO | SUCCESS | Корректное завершение работы клиентского приложения | `{"uptime_seconds": 3600}` |
| `BOT_START` | INFO | SUCCESS | Инициализация и запуск поллинга сервиса Telegram-бота | `{"polling": true}` |
| `BOT_STOP` | INFO | SUCCESS | Остановка фонового процесса Telegram-бота | `{"reason": "shutdown"}` |
| `BOT_ERROR` | ERROR | FAILURE | Сбой или ошибка в работе обработчиков бота | `{"error": "...", "traceback": "..."}` |
| `DB_CONNECTION_RECOVERED` | INFO | SUCCESS | Восстановление связи с СУБД | — |
| `DB_CONNECT_FAILED` | ERROR | FAILURE | Ошибка сетевого соединения или недоступность экземпляра СУБД | `{"error": "ODBC timeout"}` |
| `SQL_ERROR` | ERROR | FAILURE | Ошибка выполнения SQL-запроса или хранимой процедуры | `{"error": "Constraint violation"}` |
| `UNHANDLED_EXCEPTION` | CRITICAL | FAILURE | Необработанное исключение (`sys.excepthook` или callback GUI) | `{"exception_type": "...", "traceback": "..."}` |

### 3.2 Категория `AUTH` (Аутентификация, 2FA, OAuth и восстановление)

| Event Code | Уровень | Result | Когда возникает | Поля в details (JSON) |
|---|---|---|---|---|
| `REGISTER_SUBMITTED` | INFO | SUCCESS | Подача пользователем первичной заявки на регистрацию | `{"full_name": "...", "role": "reader"}` |
| `LOGIN_FAILED` | WARNING | FAILURE | Ошибка проверки пароля или попытка входа с несуществующим логином | `{"attempt": 3, "reason": "invalid_password"}` |
| `LOGIN_REJECTED` | WARNING | FAILURE | Вход отклонён из-за статуса записи или отсутствия Telegram | `reason` |
| `ACCOUNT_LOCKED` | WARNING | FAILURE | Превышение лимита попыток ввода пароля (5 раз), блокировка на 5 мин | `{"locked_until": "2026-11-15T16:00:00Z"}` |
| `TG_LINK_CODE_CREATED` | INFO | SUCCESS | Генерация одноразового кода привязки Telegram (TTL 10 мин) | `{"ttl_minutes": 10}` |
| `TG_LINKED` | INFO | SUCCESS | Привязка Telegram | `previous_user_id` при переносе привязки |
| `TG_UNLINKED` | WARNING | SUCCESS | Отвязка Telegram-аккаунта пользователя администратором | `{"target_user_id": 4}` |
| `2FA_REQUESTED` | INFO | SUCCESS | Запрос на подтверждение через Telegram | `ip_address`, если известен |
| `2FA_CONFIRMED` | INFO | SUCCESS | Подтверждение в Telegram | — |
| `2FA_DENIED` | WARNING | FAILURE | Отклонение входа в Telegram | — |
| `2FA_EXPIRED` | WARNING | FAILURE | Истечение срока подтверждения | — |
| `LOGIN_SUCCESS` | INFO | SUCCESS | Открытие сессии после подтверждения 2FA | — |
| `LOGOUT` | INFO | SUCCESS | Завершение сеанса работы и выход из системы | `{"session_duration_sec": 720}` |
| `GOOGLE_LOGIN_SUCCESS` | INFO | SUCCESS | Вход через Google OAuth | `role` |
| `GOOGLE_LOGIN_FAILED` | WARNING | FAILURE | Вход через Google не состоялся | `reason` |
| `GOOGLE_LINKED` | INFO | SUCCESS | Привязка Google-аккаунта | — |
| `GOOGLE_UNLINKED` | WARNING | SUCCESS | Отвязка Google-аккаунта | — |
| `PASSWORD_RECOVERY_REQUESTED` | INFO | SUCCESS | Запрос одноразового кода сброса пароля через Telegram | `{"channel": "telegram"}` |
| `PASSWORD_CHANGED` | INFO | SUCCESS | Успешная смена или сброс пароля пользователя | `{"type": "recovery\|profile"}` |
| `LOGIN_RECOVERY_REQUESTED` | INFO | SUCCESS | Запрос восстановления логина через Telegram | — |

### 3.3 Категория `ACCESS` (Управление доступом и ролевая политика RBAC)

| Event Code | Уровень | Result | Когда возникает | Поля в details (JSON) |
|---|---|---|---|---|
| `ACCESS_DENIED` | WARNING | FAILURE | Попытка несанкционированного доступа к сервису или разделу | `{"target_action": "admin_panel", "role": "reader"}` |
| `ROLE_CHANGED` | INFO | SUCCESS | Изменение роли администратором | `target_user_id`, `old_role`, `new_role` |
| `USER_BLOCKED` | WARNING | SUCCESS | Ручная блокировка пользователя администратором безопасности | `{"target_user_id": 4, "status": "blocked"}` |
| `USER_UNBLOCKED` | INFO | SUCCESS | Ручная разблокировка учетной записи администратором | `{"target_user_id": 4, "status": "approved"}` |
| `REGISTER_APPROVED`, `REGISTER_REJECTED` | INFO | SUCCESS | Администратор обработал заявку | `target_user_id`, `old_status`, `new_status`, `new_role_id` |
| `EVENT_LOG_VIEWED` | INFO | SUCCESS | Администратор открыл журнал | — |

### 3.4 Категория `USER_ACTION` и `DATA` (Операции над бизнес-данными)

| Event Code | Уровень | Result | Когда возникает | Поля в details (JSON) |
|---|---|---|---|---|
| `MEDICINE_CREATED` | INFO | SUCCESS | Добавление нового препарата в каталог аптеки | `{"medicine_id": 10, "name": "...", "category_id": 1}` |
| `MEDICINE_UPDATED` | INFO | SUCCESS | Изменение параметров препарата (старые и новые значения) | `{"medicine_id": 10, "old": {...}, "new": {...}}` |
| `MEDICINE_DELETED` | WARNING | SUCCESS | Удаление карточки препарата из каталога | `{"medicine_id": 10, "name": "..."}` |
| `STOCK_RESTOCKED` | INFO | SUCCESS | Поступление новой партии через `sp_RestockMedicine` | — |
| `SUPPLIER_CREATED` | INFO | SUCCESS | Добавление поставщика | `supplier_id` |
| `SUPPLIER_UPDATED` | INFO | SUCCESS | Изменение карточки поставщика | `supplier_id`, `changed_fields` |
| `SUPPLIER_DELETED` | WARNING | SUCCESS | Удаление поставщика | `supplier_id` |
| `CUSTOMER_CREATED` | INFO | SUCCESS | Добавление покупателя | `customer_id` |
| `CUSTOMER_UPDATED` | INFO | SUCCESS | Изменение карточки покупателя | `customer_id`, `changed_fields` |
| `CUSTOMER_DELETED` | WARNING | SUCCESS | Удаление покупателя | `customer_id` |
| `SALE_COMPLETED` | INFO | SUCCESS | Проведение продажи через `sp_ProcessSale` | — |

### 3.5 Категория `BACKUP` (Резервное копирование, восстановление, экспорт)

| Event Code | Уровень | Result | Когда возникает | Поля в details (JSON) |
|---|---|---|---|---|
| `BACKUP_CREATED` | INFO | SUCCESS | Успешное создание файла резервной копии (`WITH CHECKSUM`) | `{"file_name": "...", "size_bytes": 7458816, "checksum": true}` |
| `BACKUP_FAILED` | ERROR | FAILURE | Ошибка при создании резервной копии СУБД | `{"error": "Access denied / disk full"}` |
| `RESTORE_VERIFIED` | INFO | SUCCESS | Успешная валидация бэкапа через `RESTORE VERIFYONLY` | `{"file_path": "...", "verified": true}` |
| `RESTORE_STARTED` | WARNING | NULL | Начало восстановления БД | `file_name` |
| `RESTORE_OK` | INFO | SUCCESS | Восстановление БД и объединение журналов завершены | `file_name`, `events_added` |
| `RESTORE_FAILED` | CRITICAL | FAILURE | Сбой в процессе восстановления базы данных | `{"error": "..."}` |
| `EVENT_RETENTION_CHANGED` | INFO | SUCCESS | Изменён срок хранения журнала | `days` |
| `EVENT_ARCHIVE_CREATED` | INFO | SUCCESS | Партия событий перенесена из БД в зашифрованный архив | `file_name`, `events`, `days` |
| `EVENT_ARCHIVE_FAILED` | ERROR | FAILURE | Перенос партии отложен из-за ошибки архивации | `error_type`, `days` |
