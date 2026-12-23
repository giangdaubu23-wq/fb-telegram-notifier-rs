@echo off
setlocal
chcp 65001 >nul
set "APP_PORT=3456"
if not "%PORT%"=="" set "APP_PORT=%PORT%"
title FB - Telegram Notifier [Rust] (Dashboard :%APP_PORT%)
cd /d "%~dp0"

set "BIN_PATH="
if exist "target\release\fb-telegram-notifier.exe" (
    set "BIN_PATH=target\release\fb-telegram-notifier.exe"
) else if exist "fb-telegram-notifier.exe" (
    set "BIN_PATH=fb-telegram-notifier.exe"
) else if exist "target\debug\fb-telegram-notifier.exe" (
    set "BIN_PATH=target\debug\fb-telegram-notifier.exe"
)

echo ===================================================
echo   FB -^> Telegram Notifier (Rust Edition)
echo   Dang khoi dong Web Dashboard tai http://127.0.0.1:%APP_PORT%
echo ===================================================

if defined BIN_PATH (
    echo   [Binary] %BIN_PATH%
) else (
    where cargo >nul 2>nul
    if errorlevel 1 (
        echo [LOI] Khong tim thay fb-telegram-notifier.exe va chua cai dat Rust/Cargo.
        echo       Hay cai Rust ^(rustup^) roi chay: cargo build --release
        pause
        exit /b 1
    )
    echo   [Cargo] Chua co file .exe, dang chay: cargo run --release --bin fb-telegram-notifier
)

start "" /b powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command "$port = $env:APP_PORT; $health = 'http://127.0.0.1:' + $port + '/api/health'; $ui = 'http://127.0.0.1:' + $port; for ($i = 0; $i -lt 60; $i++) { try { $r = Invoke-WebRequest -UseBasicParsing -Uri $health -TimeoutSec 1; if ($r.StatusCode -eq 200) { Start-Process $ui; break } } catch {}; Start-Sleep -Milliseconds 500 }"

if defined BIN_PATH (
    "%BIN_PATH%"
) else (
    cargo run --release --bin fb-telegram-notifier
)
pause
