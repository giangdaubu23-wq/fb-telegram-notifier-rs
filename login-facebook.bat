@echo off
setlocal
chcp 65001 >nul
title FB - Telegram Notifier [Rust] - Dang nhap Facebook
cd /d "%~dp0"

set "BIN_PATH="
if exist "target\release\fb-login.exe" (
    set "BIN_PATH=target\release\fb-login.exe"
) else if exist "fb-login.exe" (
    set "BIN_PATH=fb-login.exe"
) else if exist "target\debug\fb-login.exe" (
    set "BIN_PATH=target\debug\fb-login.exe"
)

echo ===================================================
echo   FB -^> Telegram Notifier (Rust Edition)
echo   Dang mo trinh duyet de dang nhap Facebook...
echo   Sau khi dang nhap xong, cua so se tu luu va tu dong!
echo ===================================================

if defined BIN_PATH (
    echo   [Binary] %BIN_PATH%
    "%BIN_PATH%"
) else (
    where cargo >nul 2>nul
    if errorlevel 1 (
        echo [LOI] Khong tim thay fb-login.exe va chua cai dat Rust/Cargo.
        echo       Hay cai Rust ^(rustup^) roi chay: cargo build --release
        echo.
        pause
        exit /b 1
    )
    echo   [Cargo] Chua co file .exe, dang chay: cargo run --release --bin fb-login
    cargo run --release --bin fb-login
)
echo.
pause
