@echo off
:: Steam Speed Unlocker v2.3 Launcher (Pure ASCII + CRLF)
setlocal

set "PS_SCRIPT=%~dp0SteamSpeedUnlocker.ps1"
if not exist "%PS_SCRIPT%" (
    echo [Steam Speed Unlocker v2.3] ERROR: SteamSpeedUnlocker.ps1 not found.
    echo Please extract the entire ZIP archive to a folder first.
    pause
    exit /b 1
)

:: Check admin token without depending on LanmanServer service (fltmc works even if Server service is disabled)
fltmc >nul 2>&1
if not errorlevel 1 goto :RUN_SCRIPT

:: Prevent infinite UAC loop if already elevated once
if /i "%~1"=="--elevated" (
    echo [Steam Speed Unlocker v2.3] ERROR: Still not running with Administrator privileges.
    echo Please right-click Run-SteamSpeedUnlocker.bat and choose "Run as administrator".
    pause
    exit /b 1
)

:ELEVATE
set "BAT_SELF=%~f0"
powershell -NoProfile -Command "try { $q = [char]34; $cmd = '/d /c ' + $q + $q + $env:BAT_SELF + $q + ' --elevated' + $q; Start-Process -FilePath $env:ComSpec -ArgumentList $cmd -Verb RunAs } catch { exit 1 }"
if errorlevel 1 (
    echo [Steam Speed Unlocker v2.3] Administrator elevation was cancelled or blocked.
    echo Please right-click Run-SteamSpeedUnlocker.bat and choose "Run as administrator".
    pause
    exit /b 1
)
exit /b 0

:RUN_SCRIPT
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS_SCRIPT%" -Mode Menu
set "PS_EXIT=%errorlevel%"
if not "%PS_EXIT%"=="0" pause
exit /b %PS_EXIT%
