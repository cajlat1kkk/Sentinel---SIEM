#!/usr/bin/env bash
# Скрипт сборки пакета для CachyOS / Arch Linux и установки приложения Sentinel SIEM
set -euo pipefail

project_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$project_root"

echo "=== 1. Проверка зависимостей для сборки в CachyOS ==="
missing_deps=()
for cmd in cmake ninja makepkg python3; do
    if ! command -v "$cmd" &>/dev/null; then
        missing_deps+=("$cmd")
    fi
done

if [ ${#missing_deps[@]} -gt 0 ]; then
    echo "Не установлены необходимые утилиты: ${missing_deps[*]}"
    echo "Установите их командой: sudo pacman -S --needed base-devel cmake ninja qt6-base qt6-tools qt6-svg postgresql-libs"
    exit 1
fi

echo "=== 2. Сборка пакета CachyOS / Arch Linux (.pkg.tar.zst) ==="
bash "$project_root/scripts/package-arch.sh"

pkg_file=$(ls -t "$project_root/dist/arch"/sentinel-siem-*.pkg.tar.zst 2>/dev/null | head -n 1)
if [ -z "$pkg_file" ]; then
    echo "Ошибка: пакет не был создан в dist/arch/"
    exit 1
fi

echo "Пакет успешно собран: $pkg_file"

echo ""
echo "=== 3. Установка пакета в систему ==="
read -rp "Установить пакет в CachyOS прямо сейчас через pacman? [Y/n] " answer
answer=${answer:-Y}
if [[ "$answer" =~ ^[YyДд]$ ]]; then
    sudo pacman -U --needed "$pkg_file"
    echo "Sentinel SIEM успешно установлен в систему!"
    echo "Исполняемый файл: /usr/bin/sentinel-siem"
    echo "Desktop-ярлык: /usr/share/applications/sentinel-siem.desktop"
fi

echo ""
echo "=== 4. Настройка локального PostgreSQL (для работы без --demo) ==="
echo "Чтобы запустить постоянную рабочую базу:"
echo "1) Если используете системную службу:"
echo "   sudo systemctl enable --now postgresql"
echo "   sudo -u postgres createuser -s sentinel"
echo "   sudo -u postgres createdb -O sentinel sentinel"
echo "   sudo -u postgres psql -c \"ALTER USER sentinel WITH PASSWORD 'sentinel';\""
echo ""
echo "2) Или запустите встроенный dev-кластер:"
echo "   pg_ctl -D .dev/postgres -l .dev/postgres.log -o \"-h 127.0.0.1 -p 55440\" start"
echo "   SIEM_DB_PORT=55440 SIEM_DB_PASSWORD=\$(cat .dev/postgres-password) sentinel-siem --connect-env"
