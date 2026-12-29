@echo off
title PhishGuard - Phishing URL Detection System
cd /d "%~dp0"

if not exist "manage.py" cd /d "C:\Users\Ashish\.gemini\antigravity\scratch\phishing_url_detector"

if not exist "manage.py" goto :no_project
if not exist ".venv\Scripts\python.exe" goto :no_venv

echo Checking database migrations...
".venv\Scripts\python.exe" manage.py migrate
if errorlevel 1 goto :migrate_failed

echo.
echo Starting PhishGuard at http://127.0.0.1:8000/
echo Keep this window open while using the app. Press Ctrl+C to stop.
echo.

start "" cmd /c "timeout /t 2 /nobreak >nul && start http://127.0.0.1:8000/"
".venv\Scripts\python.exe" manage.py runserver
echo.
echo Server stopped.
pause
exit /b 0

:no_project
echo [ERROR] Could not find manage.py in this folder:
echo %CD%
pause
exit /b 1

:no_venv
echo [ERROR] Virtual environment .venv was not found in:
echo %CD%
echo Run: python -m venv .venv
echo Then: .venv\Scripts\pip install -r requirements.txt
pause
exit /b 1

:migrate_failed
echo.
echo [ERROR] Database migration failed. Check the error above.
pause
exit /b 1
