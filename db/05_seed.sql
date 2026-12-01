﻿-- ============================================================================
-- Скрипт 05: Первичное наполнение (Seed)
-- Не менее 20 препаратов, 5 категорий, 4 поставщика, партии, клиенты.
-- ВНИМАНИЕ: Учетная запись администратора НЕ хардкодится здесь,
-- а создается интерактивно через: python -m app.create_admin
-- Идемпотентный скрипт
-- ============================================================================

USE [PharmacyAuthDB];
GO

-- 1. Роли пользователей
IF NOT EXISTS (SELECT 1 FROM dbo.Roles WHERE role_name = N'admin')
    INSERT INTO dbo.Roles (role_name, description) VALUES (N'admin', N'Администратор безопасности и системы');

IF NOT EXISTS (SELECT 1 FROM dbo.Roles WHERE role_name = N'pharmacist')
    INSERT INTO dbo.Roles (role_name, description) VALUES (N'pharmacist', N'Фармацевт: работа с медикаментами, складом, продажами и файлами');

IF NOT EXISTS (SELECT 1 FROM dbo.Roles WHERE role_name = N'reader')
    INSERT INTO dbo.Roles (role_name, description) VALUES (N'reader', N'Читатель: только чтение неконфиденциального реестра аккаунтов');

-- 2. Категории препаратов (5 категорий)
IF NOT EXISTS (SELECT 1 FROM dbo.Categories WHERE category_name = N'Антибиотики и противомикробные')
    INSERT INTO dbo.Categories (category_name, description) VALUES (N'Антибиотики и противомикробные', N'Препараты для лечения бактериальных инфекций');

IF NOT EXISTS (SELECT 1 FROM dbo.Categories WHERE category_name = N'Обезболивающие и НПВП')
    INSERT INTO dbo.Categories (category_name, description) VALUES (N'Обезболивающие и НПВП', N'Анальгетики, жаропонижающие и противовоспалительные средства');

IF NOT EXISTS (SELECT 1 FROM dbo.Categories WHERE category_name = N'Сердечно-сосудистые средства')
    INSERT INTO dbo.Categories (category_name, description) VALUES (N'Сердечно-сосудистые средства', N'Гипотензивные, кардиотонические и антиаритмические препараты');

IF NOT EXISTS (SELECT 1 FROM dbo.Categories WHERE category_name = N'Витамины и минералы')
    INSERT INTO dbo.Categories (category_name, description) VALUES (N'Витамины и минералы', N'Витаминные комплексы, микроэлементы и общеукрепляющие средства');

IF NOT EXISTS (SELECT 1 FROM dbo.Categories WHERE category_name = N'Антигистаминные (противоаллергические)')
    INSERT INTO dbo.Categories (category_name, description) VALUES (N'Антигистаминные (противоаллергические)', N'Средства для купирования симптомов аллергии');

-- 3. Поставщики (4 поставщика)
IF NOT EXISTS (SELECT 1 FROM dbo.Suppliers WHERE name = N'ЗАО "ФармФирма Сотекс"')
    INSERT INTO dbo.Suppliers (name, contact_phone, email, address)
    VALUES (N'ЗАО "ФармФирма Сотекс"', N'+7 (495) 231-15-12', N'info@sotex.ru', N'г. Москва, ул. Производственная, д. 6');

IF NOT EXISTS (SELECT 1 FROM dbo.Suppliers WHERE name = N'АО "Нижфарм"')
    INSERT INTO dbo.Suppliers (name, contact_phone, email, address)
    VALUES (N'АО "Нижфарм"', N'+7 (831) 278-80-00', N'med@nizhpharm.ru', N'г. Нижний Новгород, ул. Салганская, д. 7');

IF NOT EXISTS (SELECT 1 FROM dbo.Suppliers WHERE name = N'ЦВ "Протек"')
    INSERT INTO dbo.Suppliers (name, contact_phone, email, address)
    VALUES (N'ЦВ "Протек"', N'+7 (495) 737-35-00', N'sales@protek.ru', N'г. Москва, Чермянский проезд, д. 7');

IF NOT EXISTS (SELECT 1 FROM dbo.Suppliers WHERE name = N'АО НПК "Катрен"')
    INSERT INTO dbo.Suppliers (name, contact_phone, email, address)
    VALUES (N'АО НПК "Катрен"', N'+7 (383) 325-10-00', N'office@katren.ru', N'г. Новосибирск, ул. Тихая, д. 1');

-- 4. Препараты (22 препарата, с привязкой к категориям)
DECLARE @cat_antibiotics INT = (SELECT category_id FROM dbo.Categories WHERE category_name = N'Антибиотики и противомикробные');
DECLARE @cat_pain INT = (SELECT category_id FROM dbo.Categories WHERE category_name = N'Обезболивающие и НПВП');
DECLARE @cat_cardio INT = (SELECT category_id FROM dbo.Categories WHERE category_name = N'Сердечно-сосудистые средства');
DECLARE @cat_vitamins INT = (SELECT category_id FROM dbo.Categories WHERE category_name = N'Витамины и минералы');
DECLARE @cat_allergy INT = (SELECT category_id FROM dbo.Categories WHERE category_name = N'Антигистаминные (противоаллергические)');

MERGE dbo.Medicines AS target
USING (VALUES
    (@cat_antibiotics, N'Амоксиклав', N'Amoxicillin + Clavulanic acid', N'Таблетки 875+125 мг №14', 1),
    (@cat_antibiotics, N'Азитромицин', N'Azithromycin', N'Капсулы 500 мг №3', 1),
    (@cat_antibiotics, N'Цефтриаксон', N'Ceftriaxone', N'Порошок д/инъекций 1.0 г №1', 1),
    (@cat_antibiotics, N'Левофлоксацин', N'Levofloxacin', N'Таблетки 500 мг №10', 1),
    (@cat_antibiotics, N'Кларитромицин', N'Clarithromycin', N'Таблетки 500 мг №14', 1),
    
    (@cat_pain, N'Ибупрофен Форте', N'Ibuprofen', N'Таблетки 400 мг №20', 0),
    (@cat_pain, N'Парацетамол Экстра', N'Paracetamol', N'Таблетки 500 мг №20', 0),
    (@cat_pain, N'Нимесулид', N'Nimesulide', N'Гранулы д/суспензии 100 мг №30', 1),
    (@cat_pain, N'Кеторолак', N'Ketorolac', N'Ампулы 30 мг/мл №10', 1),
    (@cat_pain, N'Дротаверин (Но-Шпа)', N'Drotaverine', N'Таблетки 40 мг №24', 0),
    
    (@cat_cardio, N'Эналаприл', N'Enalapril', N'Таблетки 10 мг №20', 1),
    (@cat_cardio, N'Бисопролол', N'Bisoprolol', N'Таблетки 5 мг №30', 1),
    (@cat_cardio, N'Амлодипин', N'Amlodipine', N'Таблетки 5 мг №30', 1),
    (@cat_cardio, N'Аторвастатин', N'Atorvastatin', N'Таблетки 20 мг №30', 1),
    (@cat_cardio, N'Кардиомагнил', N'Acetylsalicylic acid + Magnesium', N'Таблетки 75 мг №100', 0),

    (@cat_vitamins, N'Аскорбиновая кислота', N'Ascorbic acid', N'Драже 50 мг №200', 0),
    (@cat_vitamins, N'Аквадетрим (Витамин D3)', N'Colecalciferol', N'Капли 15 000 МЕ/мл 10 мл', 0),
    (@cat_vitamins, N'Магне B6', N'Magnesium + Pyridoxine', N'Таблетки №60', 0),
    (@cat_vitamins, N'Компливит', N'Multivitamins + Minerals', N'Таблетки №60', 0),

    (@cat_allergy, N'Цетиризин', N'Cetirizine', N'Таблетки 10 мг №20', 0),
    (@cat_allergy, N'Лоратадин', N'Loratadine', N'Таблетки 10 мг №10', 0),
    (@cat_allergy, N'Супрастин', N'Chloropyramine', N'Таблетки 25 мг №20', 0)
) AS source (category_id, name, international_name, dosage_form, prescription_required)
ON target.name = source.name
WHEN NOT MATCHED THEN
    INSERT (category_id, name, international_name, dosage_form, prescription_required)
    VALUES (source.category_id, source.name, source.international_name, source.dosage_form, source.prescription_required);

-- 5. Покупатели (5 клиентов)
IF NOT EXISTS (SELECT 1 FROM dbo.Customers WHERE full_name = N'Иванов Иван Сергеевич')
    INSERT INTO dbo.Customers (full_name, phone, discount_rate) VALUES (N'Иванов Иван Сергеевич', N'+7 (900) 111-22-33', 5.00);

IF NOT EXISTS (SELECT 1 FROM dbo.Customers WHERE full_name = N'Смирнова Анна Павловна')
    INSERT INTO dbo.Customers (full_name, phone, discount_rate) VALUES (N'Смирнова Анна Павловна', N'+7 (900) 222-33-44', 10.00);

IF NOT EXISTS (SELECT 1 FROM dbo.Customers WHERE full_name = N'Кузнецов Дмитрий Олегович')
    INSERT INTO dbo.Customers (full_name, phone, discount_rate) VALUES (N'Кузнецов Дмитрий Олегович', N'+7 (900) 333-44-55', 0.00);

IF NOT EXISTS (SELECT 1 FROM dbo.Customers WHERE full_name = N'Попова Елена Николаевна')
    INSERT INTO dbo.Customers (full_name, phone, discount_rate) VALUES (N'Попова Елена Николаевна', N'+7 (900) 444-55-66', 7.00);

IF NOT EXISTS (SELECT 1 FROM dbo.Customers WHERE full_name = N'Соколов Алексей Владимирович')
    INSERT INTO dbo.Customers (full_name, phone, discount_rate) VALUES (N'Соколов Алексей Владимирович', N'+7 (900) 555-66-77', 3.00);

-- 6. Складские партии препаратов (наполняем, если таблица пуста)
IF NOT EXISTS (SELECT 1 FROM dbo.StockBatches)
BEGIN
    DECLARE @sup1 INT = (SELECT TOP 1 supplier_id FROM dbo.Suppliers WHERE name LIKE N'%Сотекс%');
    DECLARE @sup2 INT = (SELECT TOP 1 supplier_id FROM dbo.Suppliers WHERE name LIKE N'%Нижфарм%');
    DECLARE @sup3 INT = (SELECT TOP 1 supplier_id FROM dbo.Suppliers WHERE name LIKE N'%Протек%');
    DECLARE @sup4 INT = (SELECT TOP 1 supplier_id FROM dbo.Suppliers WHERE name LIKE N'%Катрен%');

    INSERT INTO dbo.StockBatches (medicine_id, supplier_id, batch_number, quantity, unit_price, manufacture_date, expiry_date)
    SELECT 
        m.medicine_id,
        CASE (m.medicine_id % 4)
            WHEN 0 THEN @sup1
            WHEN 1 THEN @sup2
            WHEN 2 THEN @sup3
            ELSE @sup4
        END AS supplier_id,
        CONCAT(N'BATCH-', m.medicine_id, N'-2026'),
        50 + (m.medicine_id * 10),
        150.00 + (m.medicine_id * 25.50),
        CAST(DATEADD(month, -3, GETDATE()) AS DATE),
        CAST(DATEADD(month, 18, GETDATE()) AS DATE)
    FROM dbo.Medicines m;

    -- Добавим одну партию с близким к истечению сроком для демонстрации функции fn_GetExpiredBatches
    DECLARE @med1 INT = (SELECT TOP 1 medicine_id FROM dbo.Medicines WHERE name = N'Парацетамол Экстра');
    INSERT INTO dbo.StockBatches (medicine_id, supplier_id, batch_number, quantity, unit_price, manufacture_date, expiry_date)
    VALUES (@med1, @sup1, N'BATCH-EXP-001', 12, 85.00, CAST(DATEADD(month, -23, GETDATE()) AS DATE), CAST(DATEADD(day, 10, GETDATE()) AS DATE));

    PRINT 'Складские партии успешно созданы.';
END
GO

PRINT 'Скрипт 05_seed.sql выполнен успешно.';
GO
