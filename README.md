# Sentinel — Unified Security Platform (SIEM + NDR + Host Defense / XDR)

**Нативная модульная платформа мониторинга безопасности, сетевой аналитики (NDR) и защиты конечных узлов (XDR) на C++20 / Qt 6 / PostgreSQL.**

Sentinel объединяет сбор и корреляцию событий безопасности (**SIEM**), пассивный анализ трафика и сетевых потоков IPFIX/NetFlow (**NDR**) и управляемый парк хостовых агентов с безопасным активным реагированием (**Host Defense / SOAR**) в едином приложении `sentinel-siem` с интерфейсом **Twilight Slate**.

![Sentinel — Обзор безопасности](docs/screenshots/glass-overview.png)

---

## Архитектура из 3 независимых плоскостей

Система разделена логически и на уровне целей сборки CMake на три независимых контура:

```text
┌────────────────────────────────────────────────────────────────────────────┐
│ 1. CONTROL PLANE (siem_control · siem-server · sentinel-siem)              │
│    • PostgreSQL / SQLite-демо, RBAC (admin / analyst / auditor), mTLS PKI  │
│    • Внешние правила Sigma YAML/JSON + Kill-Chain (rules/) с hot-reload    │
│    • Обогащение по справочнику активов (role/criticality/owner) и фиду IOC │
│    • Incident Workflow: New → In Progress → Resolved / False Positive      │
└───────────────────────────────▲──────────────────────────▲─────────────────┘
                                │ IPFIX :4740 / JSONL      │ mTLS :7443
┌───────────────────────────────┴──────────────┐ ┌─────────┴─────────────────┐
│ 2. NETWORK DATA PLANE (siem_ndr)             │ │ 3. HOST PLANE (siem_host) │
│    • siem-capture: libpcap / AF_PACKET / PCAP│ │    • siem-agent: модульные│
│      (работает из коробки без hugepages)     │ │      capabilities         │
│    • Опционально: siem-dpdk + FD.io VPP      │ │      (collector/fw/av)    │
│      (-DSENTINEL_ENABLE_DPDK/VPP=ON) с       │ │    • Anti-Lockout SOAR:   │
│      бесшовным авто-fallback в Engines       │ │      Audit-only, Allowlist│
│    • Network Radar: детекция сканов и всплеск│ │      и обязательный TTL   │
└──────────────────────────────────────────────┘ └───────────────────────────┘
```

### Ключевые возможности
- **Внешние правила детекции с горячей перезагрузкой:** 25 правил Sigma (`.yml` / `.json`) и многошаговые корреляции Kill-Chain (`SequenceRule`) в каталоге [`rules/`](rules/) с автоматическим hot-reload без перезапуска и перекомпиляции.
- **Полноценный жизненный цикл инцидента (Case Management):** статусы `New`, `In Progress`, `Resolved`, `False Positive`, поля `assignee`, `created_at`, `updated_at`, `closed_at`, полная история переходов статусов, комментарии и таймлайн узла `±15` минут.
- **Контекстное обогащение (`enrich.cpp`):** роли активов (`endpoint`, `workstation`, `server`, `domain_controller`, `database`, `gateway`), критичность с автоматической эскалацией SLA и сопоставление с IOC-фидом (IP/CIDR/домены/URL/SHA-256) с проставлением `risk.tags`.
- **Безопасный Active Response (Anti-Lockout):**
  - режим **`Audit-only (Dry-run)` по умолчанию** — логирует намерение блокировки без сброса трафика до явного включения `Enforce`;
  - неудаляемый **защищённый `Allowlist`** (loopback, IP SIEM-сервера, management-подсети), размещаемый выше правил блокировки;
  - **обязательный `TTL`** для всех банов с автоматическим снятием по таймеру и строгая валидация в `siem-firewall-helper` без вызова shell (`sh -c`).
- **Легковесный модульный агент:** `collector`, `firewall` и `antivirus` включаются независимо в конфиге агента; при отсутствии демона `clamd` агент работает на встроенном движке (< 5 МБ RAM, без загрузки 1,5 ГБ базы `clamscan`).

---

## Скриншоты интерфейса

| Обзор безопасности (Coral) | Компактная панель и акцент Azure |
|---|---|
| ![Обзор безопасности](docs/screenshots/glass-overview.png) | ![Компактная панель и акцент Azure](docs/screenshots/glass-overview-compact.png) |

| Инциденты и реагирование SOAR | Журнал событий и аналитика |
|---|---|
| ![Инциденты и SOAR](docs/screenshots/glass-incidents.png) | ![Журнал событий](docs/screenshots/glass-events.png) |

| Правила и Active Response / NGFW | Настройки интерфейса и захвата |
|---|---|
| ![Правила и NGFW](docs/screenshots/glass-ngfw.png) | ![Настройки интерфейса](docs/screenshots/glass-settings.png) |

---

## Быстрый старт

### 1. Сборка (без тяжёлых зависимостей DPDK/VPP по умолчанию)

**Зависимости (Arch / CachyOS):**
```bash
sudo pacman -S --needed base-devel cmake ninja pkgconf qt6-base qt6-svg qt6-tools postgresql-libs libpcap openssl python
```

**Зависимости (Ubuntu 24.04 / Debian 12+):**
```bash
sudo apt update && sudo apt install -y build-essential cmake ninja-build pkg-config \
  qt6-base-dev qt6-svg-dev qt6-l10n-tools libqt6sql6-psql libqt6sql6-sqlite \
  libpq-dev libpcap-dev libssl-dev openssl python3 postgresql postgresql-client
```

**Сборка и мгновенный демо-запуск UI:**
```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 4
./build/sentinel-siem --demo --no-engines
```

> Для сборки опционального высокопроизводительного контура DPDK/VPP добавьте флаги `-DSENTINEL_ENABLE_DPDK=ON -DSENTINEL_ENABLE_VPP=ON`.

---

### 2. Запуск сквозного стенда Kill Chain (NDR → Host XDR → SIEM → Active Response)

Скрипт [`scripts/demo-killchain.py`](scripts/demo-killchain.py) поднимает полноценный воспроизводимый стенд (`PostgreSQL` + `siem-server` + `siem-agent` по mutual TLS) и проводит 4 фазы атаки и защиты:
1. **NDR (`vpp-radar` IPFIX):** фиксирует сканирование портов с адреса атакующего и проверяет предохранитель `Audit-only`;
2. **Host Plane (`siem-agent` + AV/IOC):** фиксирует компрометацию хоста с IOC-хешем дроппера и находит вредоносный файл EICAR встроенным сканером;
3. **SIEM Correlation:** связывает сетевую разведку и хостовый инцидент многошаговым правилом `SequenceRule` в единый критический инцидент (`status = New`);
4. **Safe Active Response & Workflow:** в режиме `Enforce` блокирует IP атакующего с `TTL = 30 мин` (проверяя защиту `Allowlist`), после чего аналитик проводит инцидент по циклу `New → In Progress → Resolved`.

**Автономный запуск одной командой (локальный временный PostgreSQL):**
```bash
python3 scripts/demo-killchain.py --build build
```

**Интерактивный режим стенда с открытием живой консоли `sentinel-siem`:**
```bash
python3 scripts/demo-killchain.py --build build --keep-running
```

**Запуск через Docker Compose ([`packaging/compose.yaml`](packaging/compose.yaml)):**
```bash
export SIEM_DB_PASSWORD="$(openssl rand -hex 16)"
docker compose -f packaging/compose.yaml --profile stand up --build
```

---

### 3. Запуск тестов

```bash
# Модульные, UI, offscreen-smoke и локализационные тесты (11 наборов CTest)
ctest --test-dir build --output-on-failure

# Полная интеграция: PostgreSQL + mTLS PKI + агент + syslog + IPFIX + бэкапы
python3 scripts/test-fleet.py --build build

# Сквозной сценарий Kill Chain (4 стадии)
python3 scripts/demo-killchain.py --build build

# Проверка отсутствия секретов и ключей в рабочем дереве
python3 scripts/check-secrets.py --working-tree
```

---

## Документация

- [Руководство по установке, эксплуатации в LAN и решению проблем](docs/OPERATIONS_GUIDE.md)
- [Массовое развёртывание (PKI, Ansible, Windows MSI, обновления)](docs/DEPLOYMENT_LAN.md)
- [Архитектура и границы привилегий](docs/ARCHITECTURE.md) · [Карта проекта](docs/PROJECT_MAP.md)
- [Управляемый парк и RPC API](docs/FLEET.md) · [Межсетевой экран и Active Response](docs/NGFW.md)
- [Сетевой радар IPFIX / NetFlow](docs/NETWORK_RADAR.md) · [Стенд DPDK/VPP](docs/NETWORK_LAB.md) · [RTL8168 + VPP](docs/VPP_DPDK_R8169.md)
- [Обслуживание, архивы и резервные копии](docs/MAINTENANCE.md) · [Матрица валидации](docs/VALIDATION.md)
