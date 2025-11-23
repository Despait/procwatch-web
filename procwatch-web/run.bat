@echo off
REM ProcWatch Web — Скрипт запуска на Windows

echo.
echo ========================================
echo   ProcWatch Web Launcher
echo ========================================
echo.

REM Проверяем наличие Python
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python не найден. Пожалуйста, установите Python 3.8+
    pause
    exit /b 1
)

echo [OK] Python найден

REM Проверяем наличие requirements.txt
if not exist "requirements.txt" (
    echo [ERROR] requirements.txt не найден
    pause
    exit /b 1
)

REM Устанавливаем зависимости
echo.
echo [*] Установка зависимостей...
pip install -q -r requirements.txt
if %errorlevel% neq 0 (
    echo [ERROR] Ошибка при установке зависимостей
    pause
    exit /b 1
)
echo [OK] Зависимости установлены

REM Запускаем приложение
echo.
echo [*] Запуск приложения...
echo.
echo ========================================
echo   Приложение запущено на http://localhost:5000
echo   Учётные данные:
echo   - admin / admin (администратор)
echo   - user / user (обычный пользователь)
echo.
echo   Нажмите Ctrl+C для остановки
echo ========================================
echo.

python app.py

pause
