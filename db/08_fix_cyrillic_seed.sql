-- ============================================================================
-- Скрипт 08: Исправление кодировки кириллицы в существующих справочниках
-- Идемпотентный скрипт обновления поврежденных текстовых полей (кракозябр)
-- Не выполняет DROP DATABASE и не нарушает внешние ключи (FK)
-- ============================================================================

USE [PharmacyAuthDB];
GO

-- 1. Исправление описаний ролей (по role_name в латинице)
UPDATE dbo.Roles SET description = N'Администратор безопасности и системы' WHERE role_name = N'admin';
UPDATE dbo.Roles SET description = N'Фармацевт: работа с медикаментами, складом и продажами' WHERE role_name = N'pharmacist';
UPDATE dbo.Roles SET description = N'Читатель: только чтение неконфиденциального реестра аккаунтов' WHERE role_name = N'reader';
PRINT N'Роли обновлены.';

-- 2. Исправление категорий (по category_id 1..5)
UPDATE dbo.Categories SET 
    category_name = N'Антибиотики и противомикробные', 
    description = N'Препараты для лечения бактериальных инфекций' 
WHERE category_id = 1;

UPDATE dbo.Categories SET 
    category_name = N'Обезболивающие и НПВП', 
    description = N'Анальгетики, жаропонижающие и противовоспалительные средства' 
WHERE category_id = 2;

UPDATE dbo.Categories SET 
    category_name = N'Сердечно-сосудистые средства', 
    description = N'Гипотензивные, кардиотонические и антиаритмические препараты' 
WHERE category_id = 3;

UPDATE dbo.Categories SET 
    category_name = N'Витамины и минералы', 
    description = N'Витаминные комплексы, микроэлементы и общеукрепляющие средства' 
WHERE category_id = 4;

UPDATE dbo.Categories SET 
    category_name = N'Антигистаминные (противоаллергические)', 
    description = N'Средства для купирования симптомов аллергии' 
WHERE category_id = 5;
PRINT N'Категории препаратов обновлены.';

-- 3. Исправление поставщиков (по email в латинице)
UPDATE dbo.Suppliers SET 
    name = N'ЗАО "ФармФирма Сотекс"', 
    address = N'г. Москва, ул. Производственная, д. 6' 
WHERE email = N'info@sotex.ru';

UPDATE dbo.Suppliers SET 
    name = N'АО "Нижфарм"', 
    address = N'г. Нижний Новгород, ул. Салганская, д. 7' 
WHERE email = N'med@nizhpharm.ru';

UPDATE dbo.Suppliers SET 
    name = N'ЦВ "Протек"', 
    address = N'г. Москва, Чермянский проезд, д. 7' 
WHERE email = N'sales@protek.ru';

UPDATE dbo.Suppliers SET 
    name = N'АО НПК "Катрен"', 
    address = N'г. Новосибирск, ул. Тихая, д. 1' 
WHERE email = N'office@katren.ru';
PRINT N'Поставщики обновлены.';

-- 4. Исправление препаратов (по international_name в латинице)
UPDATE dbo.Medicines SET name = N'Амоксиклав', dosage_form = N'Таблетки 875+125 мг №14' WHERE international_name = N'Amoxicillin + Clavulanic acid';
UPDATE dbo.Medicines SET name = N'Азитромицин', dosage_form = N'Капсулы 500 мг №3' WHERE international_name = N'Azithromycin';
UPDATE dbo.Medicines SET name = N'Цефтриаксон', dosage_form = N'Порошок д/инъекций 1.0 г №1' WHERE international_name = N'Ceftriaxone';
UPDATE dbo.Medicines SET name = N'Левофлоксацин', dosage_form = N'Таблетки 500 мг №10' WHERE international_name = N'Levofloxacin';
UPDATE dbo.Medicines SET name = N'Кларитромицин', dosage_form = N'Таблетки 500 мг №14' WHERE international_name = N'Clarithromycin';

UPDATE dbo.Medicines SET name = N'Ибупрофен Форте', dosage_form = N'Таблетки 400 мг №20' WHERE international_name = N'Ibuprofen';
UPDATE dbo.Medicines SET name = N'Парацетамол Экстра', dosage_form = N'Таблетки 500 мг №20' WHERE international_name = N'Paracetamol';
UPDATE dbo.Medicines SET name = N'Нимесулид', dosage_form = N'Гранулы д/суспензии 100 мг №30' WHERE international_name = N'Nimesulide';
UPDATE dbo.Medicines SET name = N'Кеторолак', dosage_form = N'Ампулы 30 мг/мл №10' WHERE international_name = N'Ketorolac';
UPDATE dbo.Medicines SET name = N'Дротаверин (Но-Шпа)', dosage_form = N'Таблетки 40 мг №24' WHERE international_name = N'Drotaverine';

UPDATE dbo.Medicines SET name = N'Эналаприл', dosage_form = N'Таблетки 10 мг №20' WHERE international_name = N'Enalapril';
UPDATE dbo.Medicines SET name = N'Бисопролол', dosage_form = N'Таблетки 5 мг №30' WHERE international_name = N'Bisoprolol';
UPDATE dbo.Medicines SET name = N'Амлодипин', dosage_form = N'Таблетки 5 мг №30' WHERE international_name = N'Amlodipine';
UPDATE dbo.Medicines SET name = N'Аторвастатин', dosage_form = N'Таблетки 20 мг №30' WHERE international_name = N'Atorvastatin';
UPDATE dbo.Medicines SET name = N'Кардиомагнил', dosage_form = N'Таблетки 75 мг №100' WHERE international_name = N'Acetylsalicylic acid + Magnesium';

UPDATE dbo.Medicines SET name = N'Аскорбиновая кислота', dosage_form = N'Драже 50 мг №200' WHERE international_name = N'Ascorbic acid';
UPDATE dbo.Medicines SET name = N'Аквадетрим (Витамин D3)', dosage_form = N'Капли 15 000 МЕ/мл 10 мл' WHERE international_name = N'Colecalciferol';
UPDATE dbo.Medicines SET name = N'Магне B6', dosage_form = N'Таблетки №60' WHERE international_name = N'Magnesium + Pyridoxine';
UPDATE dbo.Medicines SET name = N'Компливит', dosage_form = N'Таблетки №60' WHERE international_name = N'Multivitamins + Minerals';

UPDATE dbo.Medicines SET name = N'Цетиризин', dosage_form = N'Таблетки 10 мг №20' WHERE international_name = N'Cetirizine';
UPDATE dbo.Medicines SET name = N'Лоратадин', dosage_form = N'Таблетки 10 мг №10' WHERE international_name = N'Loratadine';
UPDATE dbo.Medicines SET name = N'Супрастин', dosage_form = N'Таблетки 25 мг №20' WHERE international_name = N'Chloropyramine';
PRINT N'Медикаменты обновлены.';

-- 5. Исправление покупателей (по phone в латинице/цифрах)
UPDATE dbo.Customers SET full_name = N'Иванов Иван Сергеевич' WHERE phone = N'+7 (900) 111-22-33';
UPDATE dbo.Customers SET full_name = N'Смирнова Анна Павловна' WHERE phone = N'+7 (900) 222-33-44';
UPDATE dbo.Customers SET full_name = N'Кузнецов Дмитрий Олегович' WHERE phone = N'+7 (900) 333-44-55';
UPDATE dbo.Customers SET full_name = N'Попова Елена Николаевна' WHERE phone = N'+7 (900) 444-55-66';
UPDATE dbo.Customers SET full_name = N'Соколов Алексей Владимирович' WHERE phone = N'+7 (900) 555-66-77';
PRINT N'Покупатели обновлены.';

PRINT N'Скрипт 08_fix_cyrillic_seed.sql выполнен успешно.';
GO

