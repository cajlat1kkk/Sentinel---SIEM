#!/usr/bin/env bash
# Запуск полноценного Sentinel SIEM без --demo с автоматическим подключением к PostgreSQL
set -euo pipefail

project_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$project_root"

bin_path="./build/sentinel-siem"
if [ ! -x "$bin_path" ]; then
    if command -v sentinel-siem &>/dev/null; then
        bin_path=$(command -v sentinel-siem)
    else
        echo "Сборка приложения не найдена. Собираю..."
        cmake --build build -j 4
    fi
fi

# 1. Проверка системного PostgreSQL (порт 5432)
if (echo > /dev/tcp/127.0.0.1/5432) 2>/dev/null; then
    echo "✓ Подключение к системному PostgreSQL (порт 5432)..."
    export SIEM_DB_HOST="127.0.0.1"
    export SIEM_DB_PORT=5432
    export SIEM_DB_USER="${SIEM_DB_USER:-sentinel}"
    export SIEM_DB_NAME="${SIEM_DB_NAME:-sentinel}"
    export SIEM_DB_PASSWORD="${SIEM_DB_PASSWORD:-sentinel}"
    exec "$bin_path" --connect-env "$@"
fi

# 2. Проверка dev-кластера на порту 55440
if [ -d ".dev/postgres" ]; then
    echo "Системный порт 5432 не отвечает. Проверка локального кластера .dev/postgres (порт 55440)..."
    
    # Очистка устаревших сокетов/замков если сервер фактически не запущен
    if ! pg_ctl -D .dev/postgres status &>/dev/null; then
        rm -f /tmp/.s.PGSQL.55440* 2>/dev/null || true
        rm -f .dev/postgres/postmaster.pid 2>/dev/null || true
    fi

    # Запуск сервера, если порт 55440 не отвечает
    if ! (echo > /dev/tcp/127.0.0.1/55440) 2>/dev/null; then
        echo "Запуск локального сервера PostgreSQL на порту 55440..."
        # Важно: передаём -k /tmp (в CachyOS /run/postgresql требует прав root) и -w (ждать готовности)
        pg_ctl -D .dev/postgres -l .dev/postgres.log -o "-h 127.0.0.1 -p 55440 -k /tmp" -w start || {
            echo "Предупреждение: pg_ctl завершился с кодом $?, проверяем готовность..."
        }
        
        # Ожидание готовности сокета до 10 секунд
        for _ in {1..20}; do
            if (echo > /dev/tcp/127.0.0.1/55440) 2>/dev/null; then
                break
            fi
            sleep 0.5
        done
    fi

    export SIEM_DB_HOST="127.0.0.1"
    export SIEM_DB_PORT=55440
    export SIEM_DB_USER="sentinel"
    export SIEM_DB_NAME="sentinel"
    if [ -f ".dev/postgres-password" ]; then
        export SIEM_DB_PASSWORD=$(tr -d '\r\n' < .dev/postgres-password)
    fi

    echo "✓ База данных PostgreSQL готова (127.0.0.1:55440)."
    echo "Запуск полноценного Sentinel SIEM..."
    exec "$bin_path" --connect-env "$@"
fi

echo "Ошибка: PostgreSQL не запущен ни на 5432, ни на 55440."
echo "Запустите системный PostgreSQL (sudo systemctl start postgresql) или запустите скрипт scripts/build-install-cachyos.sh."
exit 1
