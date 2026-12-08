@echo off
cd /d "%~dp0"
if not exist bridge_server.json (
    python -m tapik_bridge.admin init
    echo Add a user with: python -m tapik_bridge.admin add NAME --port 8443
    pause
    exit /b
)
python -m tapik_bridge.server --config bridge_server.json
pause
