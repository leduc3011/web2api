@echo off
title Gemini Web2API Server
cd /d "%~dp0"
echo ========================================================
echo   Dang khoi dong Gemini Web2API tren Localhost:8081
echo ========================================================
python -m gemini_web2api --config config.json
if %errorlevel% neq 0 (
    echo.
    echo [LOI] Server bi dung hoac xay ra loi. Nhan phim bat ky de thoat...
    pause >nul
)
