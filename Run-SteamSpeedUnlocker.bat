@echo off
:: Steam Speed Unlocker v1.9 Launcher (Pure ASCII + CRLF)
setlocal

set "PS_SCRIPT=%~dp0SteamSpeedUnlocker.ps1"
if not exist "%PS_SCRIPT%" (
    echo [Steam Speed Unlocker v1.9] ERROR: SteamSpeedUnlocker.ps1 not found.
    echo Please extract the entire ZIP archive to a folder first.
    pause
    exit /b 1
)

net session >nul 2>&1
if %errorlevel% neq 0 (
    set "BAT_SELF=%~f0"
    powershell -NoProfile -Command "Start-Process -FilePath $env:BAT_SELF -Verb RunAs"
    if %errorlevel% neq 0 (
        echo [Steam Speed Unlocker v1.9] Administrator elevation was cancelled or blocked.
        echo Please right-click Run-SteamSpeedUnlocker.bat and choose "Run as administrator".
        pause
        exit /b 1
    )
    exit /b 0
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%PS_SCRIPT%" -Mode Menu
if %errorlevel% neq 0 pause
endlocal
