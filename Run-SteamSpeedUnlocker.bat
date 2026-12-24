@echo off
:: Steam Speed Unlocker v2.0 Launcher (Pure ASCII + CRLF)
setlocal

set "PS_SCRIPT=%~dp0SteamSpeedUnlocker.ps1"
if not exist "%PS_SCRIPT%" (
    echo [Steam Speed Unlocker v2.0] ERROR: SteamSpeedUnlocker.ps1 not found.
    echo Please extract the entire ZIP archive to a folder first.
    pause
    exit /b 1
)

net session >nul 2>&1
if errorlevel 1 goto :ELEVATE

powershell -NoProfile -ExecutionPolicy Bypass -File "%PS_SCRIPT%" -Mode Menu
if errorlevel 1 pause
exit /b %errorlevel%

:ELEVATE
set "BAT_SELF=%~f0"
powershell -NoProfile -Command "try { Start-Process -FilePath $env:BAT_SELF -Verb RunAs } catch { exit 1 }"
if errorlevel 1 (
    echo [Steam Speed Unlocker v2.0] Administrator elevation was cancelled or blocked.
    echo Please right-click Run-SteamSpeedUnlocker.bat and choose "Run as administrator".
    pause
    exit /b 1
)
exit /b 0
