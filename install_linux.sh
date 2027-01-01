#!/bin/sh
# Installs the TapikVPN Linux client into /opt/tapikvpn (run as root from the unpacked folder).
set -eu
[ "$(id -u)" = 0 ] || { echo "run as root: sudo sh install_linux.sh"; exit 1; }
command -v nft >/dev/null || { echo "nftables (nft) is required"; exit 1; }
command -v python3 >/dev/null || { echo "python3 is required"; exit 1; }
python3 -c 'import cryptography' 2>/dev/null || { echo "install python3-cryptography first"; exit 1; }
src=$(cd "$(dirname "$0")" && pwd)
mkdir -p /opt/tapikvpn /etc/tapikvpn /var/lib/tapikvpn
cp -r "$src/tapik_bridge" "$src/tapik_linux.py" /opt/tapikvpn/
if [ -f "$src/tapik_linux_gui.py" ]; then
    cp "$src/tapik_linux_gui.py" /opt/tapikvpn/
    chmod 755 /opt/tapikvpn/tapik_linux_gui.py
    ln -sf /opt/tapikvpn/tapik_linux_gui.py /usr/local/bin/tapik-linux-gui
    if [ -f "$src/deploy/tapik-linux-gui.desktop" ]; then
        mkdir -p /usr/share/applications
        cp "$src/deploy/tapik-linux-gui.desktop" /usr/share/applications/
    fi
fi
cp "$src/deploy/tapik-linux.service" /etc/systemd/system/ 2>/dev/null || true
if command -v systemctl >/dev/null; then systemctl daemon-reload 2>/dev/null || true; fi
ln -sf /opt/tapikvpn/tapik_linux.py /usr/local/bin/tapik-linux
chmod 755 /opt/tapikvpn/tapik_linux.py
[ -f /etc/tapikvpn/profile.json ] || python3 /opt/tapikvpn/tapik_linux.py init
echo "Next: edit /etc/tapikvpn/profile.json, then: sudo tapik-linux connect  (or systemctl enable --now tapik-linux)"
