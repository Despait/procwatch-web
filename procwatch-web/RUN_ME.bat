@echo off
REM ====================================================================
REM   ProcWatch Web — Инструкция по запуску на Windows
REM ====================================================================

cls
echo.
echo     ███████████ ProcWatch Web ███████████
echo     Мониторинг процессов в браузере
echo.
echo ====================================================================
echo.

REM Проверка Python
echo [1/3] Проверка Python...
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo ERROR: Python не найден!
    echo.
    echo Пожалуйста, установите Python 3.8+ с https://www.python.org/
    echo При установке обязательно отметьте "Add Python to PATH"
    echo.
    pause
    exit /b 1
)
for /f "tokens=*" %%i in ('python --version') do set PYTHON_VERSION=%%i
echo [OK] %PYTHON_VERSION%
echo.

REM Установка зависимостей
echo [2/3] Установка зависимостей...
pip install -q Flask==2.3.3 Flask-SQLAlchemy==3.0.5 Flask-Login==0.6.2 Werkzeug==2.3.7 psutil==5.9.5 rich==13.5.2
if %errorlevel% neq 0 (
    echo ERROR: Ошибка при установке зависимостей
    pause
    exit /b 1
)
echo [OK] Зависимости установлены
echo.

REM Запуск приложения
echo [3/3] Запуск приложения...
echo.
echo ====================================================================
echo     Приложение запущено на http://localhost:5000
echo.
echo     Учётные данные:
echo     - Администратор: admin / admin
echo     - Пользователь:  user / user
echo.
echo     Нажмите Ctrl+C для остановки
echo ====================================================================
echo.

python app.py

if %errorlevel% neq 0 (
    echo.
    echo ERROR: Ошибка при запуске приложения
    echo Проверьте, что:
    echo - ProcWatch.py находится в родительской папке
    echo - Порт 5000 не используется другим приложением
    echo.
)

pause
