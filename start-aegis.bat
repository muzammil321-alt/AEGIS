@echo off
cd /d "%~dp0"
echo ============================================
echo   AEGIS - Multi-Agent Cyber Defense System
echo ============================================
echo Installing server packages (first time only)...
python -m pip install fastapi "uvicorn[standard]"
echo.
echo Starting AEGIS on http://127.0.0.1:8000
echo Keep this window open. Press Ctrl+C to stop.
start "" http://127.0.0.1:8000
python -m uvicorn backend.main:app --port 8000
pause
