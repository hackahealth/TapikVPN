@echo off
setlocal
cd /d "%~dp0"
net session >nul 2>&1
if %errorLevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
echo Checking TapikVPN requirements (Python, packages, sing-box, ...)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup_windows.ps1" -Role client
if errorlevel 1 (
    echo.
    echo Required components could not be installed. Details: setup.log
    pause
    exit /b 1
)
set /p PY=<"%~dp0.tapik_python"
set "PYW=%PY:python.exe=pythonw.exe%"
if not exist "%PYW%" set "PYW=%PY%"
echo Starting TapikVPN...
start "" "%PYW%" "%~dp0vpn_client.py"
exit /b 0
