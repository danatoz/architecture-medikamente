# Data Protection Improvement Plan — ООО «Медикаменте»

## 1. Classification of Data and Protection Methods

| Категория | Состав данных | Уровень чувствительности | Метод защиты | Приоритет |
|-----------|--------------|------------------------|--------------|-----------|
| **Medical records** | Диагнозы, история болезни, результаты анализов, рецепты | **Critical** | Шифрование при хранении (AES-256) + псевдонимизация для аналитики | **P0** |
| **PII** | ФИО, дата рождения, паспортные данные, адрес регистрации | **High** | Шифрование при хранении + RBAC + маскирование для неавторизованных ролей | **P0** |
| **Contact info** | Телефон, email | **Medium** | Шифрование при хранении | **P1** |
| **Payment data** | Суммы, даты, методы оплаты, номер транзакции | **High** | Шифрование + токенизация платежных данных | **P1** |
| **Personnel** | Зарплата, СНИЛС, ИНН, налоговые данные | **High** | Шифрование + RBAC (только кадровая служба) | **P1** |
| **Contracts** | Договоры, информированные согласия, согласия на обработку ПДн | **Medium** | Шифрование + аудит доступа | **P2** |
| **Laboratory** | Результаты, ID пациента | **High** | Псевдонимизация + шифрование при передаче и хранении | **P1** |
| **Inventory** | Закупочные цены, поставщики, остатки | **Low** | Стандартный контроль доступа | **P2** |

### Sensitivity Level Definitions

| Уровень | Определение | Примеры |
|---------|------------|---------|
| **Critical** | Данные, утечка которых приводит к тяжёлым последствиям для жизни, здоровья или репутации | Медицинские диагнозы, врачебная тайна |
| **High** | Данные, утечка которых приводит к существенным финансовым или юридическим последствиям | PII, платёжные данные, зарплата |
| **Medium** | Данные, утечка которых незначительно влияет на субъекта, но нарушает законодательство | Контактные данные, договоры |
| **Low** | Данные, не подпадающие под регулирование, но имеющие коммерческую ценность | Складские остатки, цены поставщиков |

## 2. Data Tagging Mechanism

### 2.1 Tag Categories

| Категория | Код | Применение |
|-----------|-----|-----------|
| Персональные данные | `pii` | ФИО, паспорт, адрес, телефон, email |
| Медицинские данные | `medical` | Диагнозы, результаты, история болезни |
| Платёжные данные | `payment` | Суммы, даты, методы оплаты |
| Кадровые данные | `personnel` | Зарплата, СНИЛС, ИНН |
| Договорные данные | `contract` | Согласия, договоры |
| Лабораторные данные | `lab` | Результаты анализов, ID проб |

### 2.2 Sensitivity Level Tags

| Уровень | Код | Цвет |
|---------|-----|------|
| Critical | `sensitivity:critical` | 🔴 Красный |
| High | `sensitivity:high` | 🟠 Оранжевый |
| Medium | `sensitivity:medium` | 🟡 Жёлтый |
| Low | `sensitivity:low` | 🟢 Зелёный |

### 2.3 Compliance Tags

| Тег | Значение | Использование |
|-----|----------|--------------|
| `compliance:152fz` | Подпадает под 152-ФЗ | Все PII и медицинские данные |
| `compliance:consent_required` | Требуется согласие субъекта | Поля с медицинскими данными |
| `compliance:retention:5y` | Срок хранения 5 лет | Медицинские карты (323-ФЗ) |
| `compliance:retention:75y` | Срок хранения 75 лет | Рентгеновские снимки |
| `compliance:retention:3y` | Срок хранения 3 года | Платёжные документы |
| `compliance:cross_border` | Ограничение на трансграничную передачу | Данные, передаваемые лаборатории |

### 2.4 Implementation Approach

#### Filesystem (Excel, DOCX, PDF)
```bash
# Пример установки extended attributes на файл
setfattr -n user.data.pii -v "true" patient_card.xlsx
setfattr -n user.data.medical -v "diagnosis,treatment" patient_card.xlsx
setfattr -n user.data.sensitivity -v "critical" patient_card.xlsx
setfattr -n user.compliance.retention -v "5y" patient_card.xlsx
```

#### Database Columns
```sql
-- Расширенные свойства таблицы (PostgreSQL COMMENT / MS SQL Extended Properties)
COMMENT ON COLUMN patients.full_name IS 'TAG:pii:high; TAG:compliance:152fz';
COMMENT ON COLUMN patients.passport_number IS 'TAG:pii:high; TAG:compliance:152fz';
COMMENT ON COLUMN medical_records.diagnosis IS 'TAG:medical:critical; TAG:compliance:consent_required';
COMMENT ON COLUMN payments.amount IS 'TAG:payment:high; TAG:compliance:retention:3y';
```

#### Automated Classification Rules (Regex-based engine)

| Правило | Тег | Приоритет |
|---------|-----|-----------|
| Поле содержит `^(ФИО\Фамилия\Имя\Отчество)` | `pii:high` | Высокий |
| Поле соответствует маске `\d{4}\s\d{6}` (паспорт РФ) | `pii:high` | Высокий |
| Поле содержит `(диагноз\заболевание\диагностирован)` | `medical:critical` | Высокий |
| Поле соответствует маске `\d{1,10}\.\d{2}` (сумма) | `payment:high` | Средний |
| Поле содержит `(зарплата\оклад\премия)` | `personnel:high` | Средний |
| Поле соответствует маске `\+7\d{10}` | `pii:medium` | Средний |
| Поле содержит `email` или `@` | `pii:medium` | Средний |

#### Manual Override
- Аналитики безопасности могут вручную изменять/добавлять теги через веб-интерфейс (Data Catalog)
- Все изменения тегов логируются
- Периодический ре-скан для синхронизации с правилами

#### CI/CD Integration
```yaml
# .gitlab-ci.yml — пример проверки compliance
security:data-classification:
  stage: test
  script:
    - scan-data --rules=.classification/rules.yaml --output=report.json
    - compliance-check --report=report.json --threshold=high
  only:
    - main
```

## 3. Tool and Measures Recommendations

| № | Мера | Инструмент / Технология | Назначение | Приоритет |
|---|------|------------------------|-----------|-----------|
| 1 | Шифрование данных при хранении | **AES-256** (LUKS / VeraCrypt для файловых серверов; Transparent Data Encryption для БД) | Защита данных в состоянии покоя | **P0** |
| 2 | Шифрование каналов передачи | **TLS 1.3** (сертификаты Let's Encrypt / Comodo) | Защита данных при передаче | **P0** |
| 3 | Ролевой контроль доступа (RBAC) | **Keycloak** (Open Source IAM) + LDAP | Ограничение доступа к данным по ролям | **P0** |
| 4 | Аудит доступа | **ELK Stack** (Elasticsearch + Logstash + Kibana) или **Graylog** | Сбор и анализ логов доступа к данным | **P0** |
| 5 | Управление согласиями (152-ФЗ) | **Custom module** (Spring Boot / Django) + PostgreSQL | Сбор, учёт и отзыв согласий пациентов | **P0** |
| 6 | Классификация и тегирование данных | **Apache Atlas** (Open Source) / Collibra (Enterprise) | Автоматическое обнаружение и маркировка данных | **P1** |
| 7 | DLP (Data Loss Prevention) | **Symantec DLP** / **McAfee DLP** / Open Source: **OpenDLP** | Предотвращение утечки данных | **P1** |
| 8 | Маскирование данных | **Dynamic Data Masking** (MS SQL Server / PostgreSQL pg_mask) | Скрытие чувствительных данных от непривилегированных пользователей | **P1** |
| 9 | Псевдонимизация / Токенизация | **HashiCorp Vault** (токенизация) + **Format-Preserving Encryption** | Замена идентификаторов для аналитики, защита платёжных данных | **P1** |
| 10 | Защита API | **Kong API Gateway** + **WAF** (ModSecurity / Cloudflare) | Безопасность API-эндпоинтов | **P1** |
| 11 | Управление жизненным циклом данных | **S3 Lifecycle Policies** + **AWS Glacier** / локальное архивирование | Автоматическое архивирование и удаление данных по истечении срока | **P1** |
| 12 | Мониторинг и оповещение | **Prometheus** + **Alertmanager** + **Grafana** | Обнаружение аномалий доступа | **P1** |
| 13 | Резервное копирование | **Veeam** / **Bacula** / **Duplicati** с шифрованием | Защита от потери данных | **P1** |
| 14 | Статический анализ безопасности | **SonarQube** + **Checkmarx** / **Semgrep** | Поиск уязвимостей в коде | **P2** |
| 15 | Data Catalog / Lineage | **OpenMetadata** / **DataHub** | Отслеживание происхождения данных и compliance | **P2** |
| 16 | Управление уязвимостями | **Wazuh** / **OpenVAS** | Регулярное сканирование инфраструктуры | **P2** |
| 17 | 2FA / MFA | **Keycloak OTP** / **Duo Security** | Двухфакторная аутентификация для критических операций | **P1** |

### Technology Stack Recommendation Summary

```mermaid
flowchart TB
    subgraph IAM["Identity & Access"]
        A["Keycloak + LDAP + 2FA (Duo)"]
    end
    subgraph DPL["Data Protection Layer"]
        B["AES-256 (LUKS/TDE) + Vault (tokenization)<br/>TLS 1.3 + Dynamic Masking"]
    end
    subgraph MON["Monitoring & Audit"]
        C["ELK Stack + Prometheus + Grafana"]
    end
    subgraph CC["Classification & Compliance"]
        D["Apache Atlas + Custom Tag Engine + DLP"]
    end
    subgraph INF["API & Infrastructure"]
        E["Kong Gateway + WAF + Wazuh + Veeam B/R"]
    end
    IAM --> DPL --> MON --> CC --> INF
```

## 4. Enhanced DFD Measures

### Process 1: Patient Registration

```mermaid
flowchart LR
    P[Patient] -- TLS 1.3 --> WRP[Web Registration Portal]
    WRP --> RBF[RBAC Filter<br/>Keycloak<br/>Роль: Регистратор]
    RBF --> DB[Encrypted DB/Volume<br/>AES-256 TDE / LUKS<br/>PostgreSQL / Excel]
    DB --> AL[Audit Log<br/>ELK Stack<br/>CRUD + timestamp]
```

**Добавляемые меры:**
- Шифрование данных при хранении (Excel-файлы на зашифрованном томе LUKS)
- TLS 1.3 для сетевого взаимодействия
- RBAC: только роль «Регистратор» может создавать/редактировать карточки пациентов
- Аудит всех операций создания, чтения, обновления, удаления (CRUD)
- Автоматическое тегирование полей при создании записи

### Process 2: Medical Service

```mermaid
flowchart LR
    D[Doctor] -- TLS 1.3 --> EMR[EMR System]
    EMR --> ABAC[ABAC Policy<br/>Keycloak / XACML<br/>Доступ к своим пациентам]
    ABAC --> MS[Encrypted Medical Store<br/>PostgreSQL TDE<br/>AES-256 + Pseudonymized]
    MS --> AL[Audit Log<br/>Graylog<br/>Каждый доступ протоколируется]
```

**Добавляемые меры:**
- Шифрование медицинских записей (AES-256)
- Псевдонимизация для аналитики: ФИО → UUID, диагнозы — в открытом виде
- ABAC: врач видит только своих пациентов
- Аудит каждого доступа к медицинской записи (кто, когда, что)
- Отслеживание согласий пациента на обработку медицинских данных

### Process 3: Payment Processing

```mermaid
flowchart LR
    C[Cashier] -- TLS 1.3 --> PM[Payment Module]
    PM --> TV[Tokenization<br/>HashiCorp Vault<br/>Card → Token / PCI DSS]
    TV --> ES[Encrypted Storage<br/>1С TDE + Excel LUKS]
    ES --> KKM[KKM Integration<br/>REST / TLS<br/>PCI DSS Compliant]
```

**Добавляемые меры:**
- Токенизация платёжных данных (замена номера карты на токен)
- TLS 1.3 для интеграции с ККМ (замена устаревшего OLE-протокола)
- PCI DSS-совместимое хранение (токены, а не PAN)
- Шифрование базы 1С (TDE)
- Устранение двойного ввода: единая точка входа через платёжный модуль

### Process 4: Accounting

```mermaid
flowchart LR
    B[Bookkeeper] -- TLS 1.3 --> AC[1С:Бухгалтерия]
    AC --> RBAC[RBAC + 2FA<br/>Keycloak + OTP<br/>Бухгалтер / Гл. бухгалтер]
    RBAC --> DB[1С Database TDE<br/>SQL Server / Postgres<br/>AES-256 + Client-Server]
    DB --> SOD[Separation of Duties<br/>System-enforced<br/>Ввод → Утверждение → Выплата]
```

**Добавляемые меры:**
- Шифрование финансовых данных (TDE для БД 1С)
- RBAC: разделение ролей «Бухгалтер» / «Главный бухгалтер» / «Кассир»
- 2FA для критических операций (выплата зарплаты, переводы)
- Переход с файлового режима 1С на клиент-серверный с шифрованием
- Разделение обязанностей, контролируемое на уровне системы

### Process 5: Laboratory

```mermaid
flowchart TB
    subgraph INT[Внутренняя сеть]
        DOC[Doctor] --> PS[Pseudonymization Module]
        PS --> LS[Lab System]
        PS --> VT[Vault Tokenization<br/>Patient ID → UUID]
    end
    LS -- TLS 1.3 --> GW[External Lab API Gateway<br/>mTLS + API Key]
```

**Добавляемые меры:**
- Псевдонимизация данных перед передачей внешней лаборатории (ФИО → UUID)
- Шифрование результатов при передаче (TLS 1.3 / mTLS) и хранении
- DPIA с внешней лабораторией и подписание DPA (Data Processing Agreement)
- Минимизация данных: передавать только ID и тесты, без паспортных данных
- Аудит всех запросов к внешней лаборатории

### Process 6: Warehouse

```mermaid
flowchart LR
    S[Storekeeper] -- TLS 1.3 --> WM[Warehouse Module]
    WM --> RBAC[Standard RBAC<br/>Keycloak<br/>Кладовщик / Закупщик]
    RBAC --> EPD[Encrypted Pricing Data<br/>Column-level AE / TDE<br/>Цены отдельно от остатков]
    EPD --> MTLS[1C Integration<br/>mTLS<br/>Взаимная аутентификация]
```

**Добавляемые меры:**
- Стандартный контроль доступа через RBAC
- Шифрование чувствительных ценовых данных (column-level encryption в БД)
- Защита канала интеграции с 1С через mTLS
- Разделение прав: кладовщик видит остатки, но не цены закупки

## 5. Recommended Implementation Roadmap

### Phase 1 — Immediate (0–1 month)

| Задача | Длительность | Зависимости | Ответственный |
|--------|-------------|-------------|---------------|
| Шифрование данных при хранении (LUKS для файловых серверов, TDE для БД) | 1 неделя | Аудит текущей инфраструктуры | Системный администратор |
| Настройка TLS 1.3 для всех внешних и внутренних каналов | 1 неделя | Выпуск/закупка сертификатов | Системный администратор |
| Внедрение Keycloak: RBAC-модель (роли: Регистратор, Врач, Бухгалтер, Лаборант и т.д.) | 2 недели | Развёртывание Keycloak | DevSecOps |
| Настройка ELK Stack для сбора логов аутентификации и доступа к файлам | 1 неделя | Keycloak integration | Системный администратор |
| Назначение ответственного за ПДн (приказ) | 1 день | — | Генеральный директор |
| Базовая процедура управления согласиями (журнал + шаблоны) | 1 неделя | — | Юрист + Администратор |

**Milestone Phase 1:** Базовый уровень защиты — шифрование, контроль доступа, аудит.

### Phase 2 — Short-term (1–3 months)

| Задача | Длительность | Зависимости | Ответственный |
|--------|-------------|-------------|---------------|
| Развёртывание Apache Atlas / системы тегирования данных | 4 недели | Phase 1 complete | Data Engineer |
| Написание правил автоматической классификации (regex engine) | 2 недели | Atlas deployed | Data Engineer |
| Разработка модуля управления согласиями пациентов (web + DB) | 4 недели | Phase 1 complete | Разработчик (Backend) |
| Внедрение DLP-системы (Symantec / OpenDLP) | 3 недели | Phase 1 complete | Security Engineer |
| Проведение DPIA для всех процессов | 2 недели | Phase 1 complete | Юрист + ИБ-специалист |
| DPA с внешней лабораторией | 1 неделя | DPIA | Юрист |
| Настройка резервного копирования с шифрованием (Veeam) | 1 неделя | Phase 1 complete | Системный администратор |

**Milestone Phase 2:** Контроль данных — классификация, DLP, согласия, резервное копирование.

### Phase 3 — Medium-term (3–6 months)

| Задача | Длительность | Зависимости | Ответственный |
|--------|-------------|-------------|---------------|
| Внедрение токенизации (HashiCorp Vault) для платёжных данных | 3 недели | Phase 1 complete | DevOps |
| Псевдонимизация медицинских данных для аналитики | 4 недели | Vault deployed | Data Engineer |
| API Gateway (Kong) + WAF | 3 недели | Phase 1 complete | DevSecOps |
| Dynamic Data Masking для БД | 2 недели | Phase 2 complete | DBA |
| Настройка Prometheus + Alertmanager для мониторинга безопасности | 2 недели | Phase 1 complete | DevOps |
| Внедрение 2FA (Keycloak OTP / Duo) для критических операций | 1 неделя | Keycloak | DevOps |
| Автоматизация управления жизненным циклом данных (S3 Lifecycle / архив) | 3 недели | Phase 2 complete | DevOps |

**Milestone Phase 3:** Глубокая защита — токенизация, псевдонимизация, API security, мониторинг.

### Phase 4 — Long-term (6–12 months)

| Задача | Длительность | Зависимости | Ответственный |
|--------|-------------|-------------|---------------|
| Внедрение Data Catalog (OpenMetadata / DataHub) + Data Lineage | 8 недель | Phase 2–3 complete | Data Engineer |
| Автоматическое сканирование compliance (CI/CD integration) | 4 недели | Phase 2 complete | DevSecOps |
| Управление уязвимостями (Wazuh / OpenVAS) + регулярные пентесты | 4 недели | Phase 3 complete | Security Engineer |
| Построение SOC (Security Operations Center) — процесс реагирования на инциденты | 8 недель | Phase 3 complete | Security Team |
| Автоматизация отчётности по 152-ФЗ (Роскомнадзор) | 4 недели | Phase 2–3 complete | Разработчик |
| Переход на клиент-серверный режим 1С (если не выполнено ранее) | 4 недели | — | Администратор 1С |

**Milestone Phase 4:** Зрелая ИБ-инфраструктура — полное соответствие 152-ФЗ, автоматизация compliance, проактивная защита.

### Roadmap Timeline

```mermaid
gantt
    title Roadmap Timeline
    dateFormat  YYYY-MM-DD
    axisFormat  %b

    section Phase 1
    Фаза 1 :p1, 2025-01-01, 30d
    section Phase 2
    Фаза 2 :p2, after p1, 60d
    section Phase 3
    Фаза 3 :p3, after p2, 90d
    section Phase 4
    Фаза 4 :p4, after p3, 180d
```

## Appendix A: Cost Estimation (Approximate)

| Компонент | Примерная стоимость (разовая) | Примерная стоимость (ежегодно) |
|-----------|------------------------------|-------------------------------|
| Keycloak (Open Source) | 0 ₽ | 0 ₽ (self-hosted) |
| HashiCorp Vault | 0–150,000 ₽ (Enterprise) | 0–60,000 ₽ |
| ELK Stack (self-hosted) | 0 ₽ | Инфраструктура (сервер) |
| LUKS / TDE | 0 ₽ (LUKS) / от 70,000 ₽ (MS SQL TDE) | Зависит от лицензий |
| Kong API Gateway | 0 ₽ (OSS) / от 200,000 ₽ (Enterprise) | 0–80,000 ₽ |
| OpenMetadata / DataHub | 0 ₽ (self-hosted) | Инфраструктура |
| Symantec DLP | от 300,000 ₽ | от 150,000 ₽ |
| Veeam Backup | от 100,000 ₽ | от 50,000 ₽ |
| Сертификаты TLS | 0 ₽ (Let's Encrypt) / от 5,000 ₽ (Comodo) | 0–5,000 ₽ |
| **Total Estimated** | **~400,000–1,000,000 ₽** | **~200,000–400,000 ₽/год** |

## Appendix B: Compliance Checklist (152-ФЗ)

| Требование 152-ФЗ | Статус (текущий) | Целевой | Фаза |
|-------------------|-----------------|---------|------|
| Уведомление об обработке ПДн (ст. 22) | ❌ Отсутствует | ✅ | Фаза 1 |
| Согласие на обработку (ст. 9) | ❌ Не систематизировано | ✅ Автоматизировано | Фаза 2 |
| Обеспечение безопасности (ст. 19) | ❌ Не обеспечено | ✅ Шифрование + RBAC + аудит | Фаза 1 |
| Назначение ответственного (ст. 22.1) | ❌ Не назначен | ✅ | Фаза 1 |
| DPIA (ст. 16) | ❌ Не проведена | ✅ | Фаза 2 |
| Реестр операций (ст. 20) | ❌ Отсутствует | ✅ | Фаза 2 |
| Уведомление об утечках (ст. 21.1) | ❌ Нет процедуры | ✅ | Фаза 3 |
| Контроль трансграничной передачи (ст. 12) | ❌ Не контролируется | ✅ | Фаза 3 |
| Уничтожение ПДн (ст. 7) | ❌ Нет процедуры | ✅ | Фаза 3 |
