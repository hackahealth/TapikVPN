@echo off
rem Tapik Bridge server for Windows.
rem   bridge_server.bat            installs what is missing, then opens the server panel (GUI)
rem   bridge_server.bat --console  same checks, then runs the server in this console window
setlocal
cd /d "%~dp0"
net session >nul 2>&1
if %errorLevel% neq 0 (
    if "%~1"=="" (
        powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    ) else (
        powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%~1' -Verb RunAs"
    )
    exit /b
)
echo Checking Tapik Bridge requirements (Python, packages, firewall)...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup_windows.ps1" -Role server
if errorlevel 1 (
    echo.
    echo Required components could not be installed. Details: setup.log
    pause
    exit /b 1
)
set /p PY=<"%~dp0.tapik_python"
if /i "%~1"=="--console" goto console
set "PYW=%PY:python.exe=pythonw.exe%"
if not exist "%PYW%" set "PYW=%PY%"
echo Opening the Tapik Bridge panel...
start "" "%PYW%" -m tapik_bridge.gui --config "%~dp0bridge_server.json"
exit /b 0

:console
if not exist bridge_server.json "%PY%" -m tapik_bridge.admin init
:serve
rem exit code 75: the server installed a new version from GitHub and wants to be started again
"%PY%" -m tapik_bridge.server --config bridge_server.json --supervised
if errorlevel 75 if not errorlevel 76 goto serve
pause
exit /b
