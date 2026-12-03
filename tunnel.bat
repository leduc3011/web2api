@echo off
title Cloudflare Tunnel for gemini-web2api
cd /d "%~dp0"

echo ================================================================
echo   Dang khoi tao Cloudflare Tunnel cho gemini-web2api (cong 8081)
echo ================================================================

if not exist "cloudflared.exe" (
    echo [THONG BAO] Khong tim thay cloudflared.exe, dang tu dong tai ve...
    powershell -Command "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -Uri 'https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe' -OutFile 'cloudflared.exe'"
    if not exist "cloudflared.exe" (
        echo [LOI] Khong the tai cloudflared.exe. Vui long kiem tra ket noi mang.
        pause
        exit /b 1
    )
    echo [THANH CONG] Da tai xong cloudflared.exe!
)

echo.
echo Dang tao duong link cong khai de Kaggle ket noi ve may ban...
echo Hay tim dong co dang: https://xxxx.trycloudflare.com
echo ================================================================
echo.

cloudflared.exe tunnel --protocol http2 --url http://127.0.0.1:8081
pause
