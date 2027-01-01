#!/bin/sh
# Linux graphical lab gate. Requires Tk and Xvfb; no privileged/system network actions.
set -eu
command -v xvfb-run >/dev/null || { echo "xvfb-run is required"; exit 1; }
export TAPIK_REQUIRE_GUI_SMOKE=1 PYTHONDONTWRITEBYTECODE=1
exec xvfb-run -a python3 -m unittest discover -s tests -p test_linux_gui_display.py
