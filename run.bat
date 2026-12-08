@echo off
net session >nul 2>&1
if %errorLevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
cd /d "%~dp0"
echo Installing required Python packages...
python -m pip install -r requirements.txt
if errorlevel 1 (
    echo Dependency installation failed. Check Python and your internet connection.
    pause
    exit /b 1
)
echo Starting VPN Client...
python vpn_client.py
pause
