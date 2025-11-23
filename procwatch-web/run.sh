#!/bin/bash
# ProcWatch Web — Скрипт запуска на Linux/macOS

echo ""
echo "========================================"
echo "  ProcWatch Web Launcher"
echo "========================================"
echo ""

# Проверяем наличие Python
if ! command -v python3 &> /dev/null; then
    echo "[ERROR] Python3 не найден. Пожалуйста, установите Python 3.8+"
    exit 1
fi

echo "[OK] Python3 найден"

# Проверяем наличие requirements.txt
if [ ! -f "requirements.txt" ]; then
    echo "[ERROR] requirements.txt не найден"
    exit 1
fi

# Устанавливаем зависимости
echo ""
echo "[*] Установка зависимостей..."
pip3 install -q -r requirements.txt
if [ $? -ne 0 ]; then
    echo "[ERROR] Ошибка при установке зависимостей"
    exit 1
fi
echo "[OK] Зависимости установлены"

# Запускаем приложение
echo ""
echo "[*] Запуск приложения..."
echo ""
echo "========================================"
echo "  Приложение запущено на http://localhost:5000"
echo "  Учётные данные:"
echo "  - admin / admin (администратор)"
echo "  - user / user (обычный пользователь)"
echo ""
echo "  Нажмите Ctrl+C для остановки"
echo "========================================"
echo ""

python3 app.py
