# Data Classification Engine — Design Document

## 1. Classification Engine Architecture

### 1.1 Problem Statement

Данные, поступающие в аналитическое хранилище, имеют следующие особенности:
- Структуры данных на входе подвержены частым структурным изменениям (новые поля в Excel, изменение схемы 1С)
- Данные не размечены на предмет класса конфиденциальности
- Источники гетерогенны: PostgreSQL, 1С (файловый режим), Excel/CSV, внешняя лаборатория

### 1.2 High-Level Design

Движок классификации реализован как конвейер (pipeline) из трёх последовательных слоёв, размещённых перед загрузкой в озеро данных:

```mermaid
flowchart LR
    Sources[Источники] --> Ingestion[Schema & Ingestion Layer]
    Ingestion --> Pipeline[Classification Pipeline]
    Pipeline --> Processing[Processing Layer]
    Processing --> Lake[Data Lake]
```

#### 1.2.1 Schema & Ingestion Layer

| Компонент | Назначение | Технология |
|-----------|-----------|------------|
| **Schema Registry** | Управление схемами входящих данных; версионирование; обнаружение структурных изменений (schema drift) | Apache Kafka Schema Registry / AWS Glue Schema Registry |
| **Batch Ingestion Adapter** | Пакетная загрузка из всех источников; нормализация форматов; буферизация | Apache Spark Structured Streaming + Kafka |

Schema Registry решает проблему **структурных изменений**: каждая новая версия схемы регистрируется, все незарегистрированные поля (без тегов) отправляются в Schema Change Alert.

#### 1.2.2 Classification Pipeline

Pipeline состоит из четырёх последовательных шагов:

**Шаг 1 — Pattern Detector (Regex Engine)**

Автоматическое обнаружение PII по регулярным выражениям:

| Маска | Тип данных | Тег | Чувствительность |
|-------|-----------|-----|-----------------|
| `\d{4}\s?\d{6}` | Паспорт РФ | `pii:passport` | high |
| `\+7\d{10}` | Телефон | `pii:phone` | medium |
| `\d{3}-\d{3}-\d{3} \d{2}` | СНИЛС | `pii:snils` | high |
| `[^@]+@[^@]+\.[^@]+` | Email | `pii:email` | medium |
| `\d{12}` | ИНН | `pii:inn` | high |
| `серия \d{4} № \d{6}` | Паспорт (текстовый) | `pii:passport` | high |

**Шаг 2 — ML Classifier (NLP Model)**

NLP-модель (fine-tuned BERT / ruBERT) для семантического анализа:
- Медицинские термины: диагнозы, заболевания, симптомы → `medical:critical`
- Названия лекарств, дозировки → `medical:high`
- Контекст: "жалобы", "анамнез", "заключение" → `medical:critical`

Модель обучается на исторических данных медицинских карт и периодически дообучается при появлении новых типов записей.

**Шаг 3 — Rule Engine**

Конфигурируемый движок правил (YAML/JSON):

```yaml
rules:
  - name: "Паспортные данные"
    condition: "field_name MATCHES 'passport|pasport|паспорт' OR field_value MATCHES '\\d{4}\\s?\\d{6}'"
    tags:
      - pii:high
      - compliance:152fz
    action: pseudonymize

  - name: "Медицинский диагноз"
    condition: "field_name MATCHES 'diagnosis|diag|диагноз|заключение'"
    tags:
      - medical:critical
      - compliance:consent_required
    action: pseudonymize

  - name: "Сумма платежа"
    condition: "field_name MATCHES 'amount|sum|сумма|payment' AND field_type = 'numeric'"
    tags:
      - payment:high
    action: mask
```

Правила имеют приоритет: явные (по имени поля) имеют высший приоритет, контентные (по значению) — средний, ML-определение — базовый. Override возможен через Data Catalog.

**Шаг 4 — Consistency Checker**

Валидация классификации перед загрузкой:
- Проверка: есть ли у пациента действующее согласие на обработку (через Consent Service API)
- Если consent отозван — данные блокируются, отправляется оповещение
- Если consent истёк — данные маркируются для автоматического удаления (retention pipeline)

#### 1.2.3 Processing Layer

| Компонент | Назначение |
|-----------|-----------|
| **Tag & Metadata Manager** | Применяет sensitivity-теги к данным; синхронизирует метаданные с Data Catalog |
| **Pseudonymization Service** | Заменяет PII/Medical на токены (HashiCorp Vault); ФИО → UUID, паспорт → токен |
| **Data Quality Monitor** | Собирает метрики качества классификации |
| **Schema Change Alert** | Отправляет алерт при обнаружении полей без тегов или структурных изменениях |

### 1.3 Privacy by Design Principles

| Принцип | Реализация |
|---------|-----------|
| **Proactive not Reactive** | Классификация выполняется до загрузки в хранилище |
| **Privacy as Default** | Все данные по умолчанию считаются конфиденциальными до проверки |
| **Privacy Embedded** | Классификация — обязательная стадия пайплайна, без тегов данные не попадают в аналитику |
| **End-to-End Security** | Данные шифруются на всех этапах; токенизация до загрузки в BI |
| **Visibility and Transparency** | Все решения классификации логируются; Data Catalog показывает lineage |
| **Respect for User Privacy** | Consent проверяется перед каждой загрузкой; данные без согласия блокируются |

---

## 2. Data Warehouse Layers

Предлагается организация хранилища данных с разделением на пять зон, учитывающих конфиденциальность данных:

### 2.1 Zone Architecture

```mermaid
flowchart TB
    subgraph DL["DATA LAKE (ClickHouse / S3)"]
        direction TB
        Raw[Raw Zone Staging<br/>Сырые данные + теги] --> Pseudo[Pseudonymized Zone<br/>PII→Token, Med→Pseudonym]
        Pseudo --> Agg[Aggregated Zone<br/>Витрины, Агрегаты]
        Agg --> BIML[BI / ML]

        Raw -.-> Vault[Sensitive Data Vault<br/>PostgreSQL TDE<br/>AES-256, JIT-доступ, аудит]
    end

    Audit[Audit Trail ELK<br/>Логи классификации, доступа, алерты] -.-> DL
```

### 2.2 Zone Descriptions

#### Raw Zone (Staging Level)

| Аспект | Описание |
|--------|---------|
| **Назначение** | Временное хранение исходных данных с sensitivity-тегами перед обработкой |
| **Формат** | ClickHouse / S3 (Parquet) |
| **Доступ** | Только Classification Engine (сервис-сервисная аутентификация) |
| **Шифрование** | S3 Server-Side Encryption (AES-256) |
| **Retention** | Автоочистка после успешной загрузки в нижележащие зоны (7 дней) |
| **Теги** | Все поля размечены тегами; незатегированные поля — алерт |

#### Pseudonymized Zone (Analytics Level)

| Аспект | Описание |
|--------|---------|
| **Назначение** | Псевдонимизированные данные для аналитиков, BI, ML/AI |
| **Формат** | ClickHouse (MergeTree) |
| **Доступ** | Аналитики, BI-инструменты, ML Engineer (через IAM) |
| **Шифрование** | ClickHouse TDE |
| **Трансформация** | PII → токен (Vault), мед. данные → псевдоним, даты → месяц/год |
| **Связь с Raw** | Возможность обратного разрешения токена только через Vault audit |

#### Aggregated Zone (Presentation Level)

| Аспект | Описание |
|--------|---------|
| **Назначение** | Агрегированные данные для BI-дашбордов и отчётов |
| **Формат** | ClickHouse (материализованные представления) |
| **Доступ** | BI (Superset/Grafana), руководители отделов |
| **Содержимое** | Агрегаты: кол-во приёмов, выручка, загрузка врачей — без PII |

#### Sensitive Data Vault

| Аспект | Описание |
|--------|---------|
| **Назначение** | Защищённое хранение критических и высокочувствительных данных |
| **Формат** | PostgreSQL TDE (отдельный кластер) |
| **Доступ** | JIT (Just-In-Time) через Teleport; только роль "Security Officer" |
| **Шифрование** | AES-256 (на уровне столбцов через pgcrypto) |
| **Аудит** | Каждый SELECT/INSERT/UPDATE логируется в ELK; алерт на нестандартные запросы |
| **Retention** | Минимальный срок хранения (согласно 152-ФЗ и 323-ФЗ); автоматическое удаление |

#### Audit Trail

| Аспект | Описание |
|--------|---------|
| **Назначение** | Логи всех операций классификации и доступа к данным |
| **Формат** | ELK Stack (Elasticsearch) |
| **События** | Классификация, доступ, schema change, consent check, error |
| **Алерты** | Нетипичный доступ, массовое скачивание, доступ без согласия |

### 2.3 Data Flow Through Layers

```mermaid
flowchart LR
    Source[Source] --> CE[Classification Engine]
    CE --> Raw[Raw Zone<br/>теги]
    Raw --> Pseudo[Pseudonymized Zone<br/>токены]
    Pseudo --> Agg[Aggregated Zone<br/>агрегаты]
    Agg --> BIML[BI / ML]

    CE --> Vault[Sensitive Data Vault<br/>шифр.]
    CE --> Audit[Audit Trail<br/>логи]
```

---

## 3. Metrics for Classification Effectiveness

### 3.1 Core Quality Metrics

| Метрика | Формула | Цель | Как помогает |
|---------|---------|------|-------------|
| **Precision** (Точность) | TP / (TP + FP) | > 95% | Минимизация ложных срабатываний, снижение ручного re-classify |
| **Recall** (Полнота) | TP / (TP + FN) | > 98% | Минимизация пропущенных sensitive-данных |
| **F1-Score** | 2 × (P × R) / (P + R) | > 96% | Сбалансированная оценка качества классификации |
| **Coverage** | ClassifiedFields / TotalFields | > 99.9% | Доля полей, получивших хотя бы один тег; контроль "серых зон" |
| **FP Rate** | FP / (FP + TN) | < 1% | Частота ложных срабатываний (PII там, где его нет) |
| **FN Rate** | FN / (FN + TP) | < 0.5% | Частота пропусков sensitive-данных |

### 3.2 Operational Metrics

| Метрика | Описание | Цель |
|---------|----------|------|
| **Classification Latency** | Время от поступления данных до присвоения тегов | < 2 мин на пакет 10M записей |
| **Schema Drift Detection Time** | Время между появлением нового поля и его обнаружением | < 1 мин |
| **Unclassified Field Ratio** | Доля полей без тегов после прохождения пайплайна | < 0.1% |
| **Manual Override Rate** | Доля тегов, изменённых вручную через Data Catalog | < 2% |
| **Consent Block Rate** | Доля записей, заблокированных из-за отсутствия согласия | мониторинг |
| **Pipeline Error Rate** | Доля пакетов, завершившихся с ошибкой классификации | < 0.01% |

### 3.3 How Metrics Drive Optimization

1. **Снижение FP (ложных срабатываний)**: Если Precision < 95%, оптимизируем regex-шаблоны и правила — уточняем маски, добавляем контекстные фильтры, настраиваем порог ML-модели.

2. **Снижение FN (пропусков)**: Если Recall < 98%, дообучаем ML-модель на новых примерах, добавляем regex-шаблоны, анализируем false negative через Data Lineage.

3. **Улучшение Coverage**: Если покрытие < 99.9%, расследуем незатегированные поля — добавляем правила или обновляем Schema Registry.

4. **Снижение Manual Override**: High override rate (> 2%) сигнализирует о некачественных правилах или новых типах данных — пересматриваем конфигурацию.

5. **Schema Drift**: При обнаружении структурных изменений автоматически обновляем Schema Registry и отправляем задачу аналитику на проверку новых полей.

---

## 4. Scalability

### 4.1 Horizontal Scaling Strategy

| Компонент | Стратегия масштабирования | Технология |
|-----------|--------------------------|------------|
| Batch Ingestion | Partitioning по источнику; параллельные Spark-джобы | Apache Spark + Kafka partitions |
| Schema Registry | Кластеризация; leader-follower репликация | Kafka Schema Registry cluster |
| Pattern Detector | Распределённая обработка по партициям данных | Spark UDF / MapReduce |
| ML Classifier | Model serving на GPU-нодах; batch inference | TensorFlow Serving / ONNX + K8s |
| Rule Engine | Stateless, горизонтальное масштабирование | K8s HPA (Horizontal Pod Autoscaler) |
| Pseudonymization | Sharding по Vault-кластерам; cache token mapping | HashiCorp Vault Enterprise + Redis |
| Data Quality Monitor | Асинхронный сбор метрик через Kafka | Prometheus + Alertmanager |

### 4.2 Scaling Dimensions

| Сценарий | Механизм расширения |
|----------|-------------------|
| **Рост числа филиалов** | Kafka partitions по филиалу; параллельные пайплайны; региональные Vault-кластеры |
| **Рост числа пациентов (5x)** | Авто-скейлинг Spark-джобов; увеличение партиций; ClickHouse shared-nothing архитектура |
| **Новые типы данных** | Schema Registry — новая схема = новая версия; Rule Engine — новые правила через ConfigMap без деплоя |
| **Новые источники** | Batch Ingestion Adapter — плагинная архитектура; добавить коннектор → новый pipeline |
| **Рост нагрузки на ML** | GPU-автоскейлинг; batch inference; модель quantized для CPU inference |
| **Рост числа аналитиков** | IAM (Keycloak) — новые роли без остановки; Data Catalog RBAC — сегментация доступа |

### 4.3 Specific Measures for Data Growth

1. **ClickHouse**: Используется как основное хранилище Data Lake. ClickHouse имеет shared-nothing архитектуру — добавление узлов линейно увеличивает производительность запросов.

2. **Kafka**: Буферизация входящих потоков позволяет обрабатывать пиковые нагрузки без потери данных. Retention настроен на 7 дней для повторной обработки.

3. **Separation of Compute and Storage**: S3 (MinIO / Ceph) используется как storage layer; Spark/ClickHouse — как compute. Это позволяет независимо масштабировать вычислительные мощности и объём хранения.

4. **Data Lifecycle Management**: Автоматическое перемещение данных между Hot/Warm/Cold storage tier на основе политик:
   - Hot (NVMe): данные текущего месяца — быстрый доступ
   - Warm (SSD): данные до 6 месяцев — средний доступ
   - Cold (HDD/S3): данные до 5 лет — архив
   - Delete: после истечения retention (проверка Consent Service)

5. **CI/CD for Classification Rules**: Правила и ML-модели версионируются в Git (DVC для моделей). Развёртывание через GitOps (ArgoCD). A/B тестирование новых правил на 10% трафика.

---

## 5. Integration with Existing Architecture

Classification Engine встраивается в целевую архитектуру, определённую в Task2:

- **Слой Privacy by Design**: Движок является эволюцией компонента "Сервис классификации данных (Apache Atlas)", расширяя его до полноценного пайплайна с учётом batch-загрузки в Data Lake.
- **Операционная БД (PostgreSQL)**: Источник данных для классификации.
- **Data Lake (ClickHouse/S3)**: Целевое хранилище для классифицированных данных.
- **IAM (Keycloak)**: Аутентификация и авторизация компонентов движка.
- **Сервис псевдонимизации (Vault)**: Интеграция для токенизации PII.
- **Сервис управления согласиями**: Проверка consent перед загрузкой.
- **Аудит и мониторинг (ELK)**: Приём логов классификации и доступа.
- **Data Catalog (DataHub)**: Получение метаданных и ручной override тегов.
- **ML/AI Engine**: Потребитель псевдонимизированных данных.

---

## Appendix A: Classification Tag Schema

| Тег | Значение | Применение |
|-----|----------|------------|
| `sensitivity:critical` | Критические (медицинские тайны) | Диагнозы, история болезни |
| `sensitivity:high` | Высокие (PII, паспорт) | ФИО, паспорт, СНИЛС, ИНН |
| `sensitivity:medium` | Средние (контакты) | Телефон, email |
| `sensitivity:low` | Низкие (без PII) | Остатки ТМЦ, цены |
| `compliance:152fz` | 152-ФЗ | Все персональные данные |
| `compliance:consent_required` | Требуется согласие | Медицинские данные |
| `compliance:retention:Ny` | Срок хранения N лет | Настраивается per-поле |
| `classification:pattern` | Определён regex | Автоматический тег |
| `classification:ml` | Определён ML-моделью | Автоматический тег (ML) |
| `classification:manual` | Установлен вручную | Override через Data Catalog |
| `classification:pending_review` | Требует проверки | Новые поля без явного тега |
