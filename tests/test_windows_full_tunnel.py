"""Issue #27 on real Windows: Whole system mode connects, and sing-box never outlives its session.

Runs the real client window, sing-box, TUN adapter and firewall rules; only the remote Bridge is replaced
by a local SOCKS5 server that answers every request itself. Changes the network of the machine for a few
seconds, so it runs only with TAPIK_WINDOWS_TUNNEL_SMOKE=1, as Administrator, with bin/sing-box.exe present.
"""
import json
import os
import socket
import socketserver
import subprocess
import sys
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
ENABLED = sys.platform == "win32" and os.environ.get("TAPIK_WINDOWS_TUNNEL_SMOKE") == "1"
NAME = "whole-system.test"


class FakeBridgeExit(socketserver.StreamRequestHandler):
    """SOCKS5 without authentication; replies to any HTTP request with the name it was asked for."""

    def handle(self):
        try:
            _, count = self.rfile.read(2)
            self.rfile.read(count)
            self.wfile.write(b"\x05\x00")
            _, command, _, kind = self.rfile.read(4)
            if kind == 3:
                host = self.rfile.read(self.rfile.read(1)[0]).decode()
            else:
                host = socket.inet_ntop(socket.AF_INET if kind == 1 else socket.AF_INET6,
                                        self.rfile.read(4 if kind == 1 else 16))
            self.rfile.read(2)
            if command != 1:
                self.wfile.write(b"\x05\x07\x00\x01" + bytes(6))
                return
            self.wfile.write(b"\x05\x00\x00\x01" + bytes(6))
            while self.rfile.readline().strip():
                pass
            body = ("via-bridge " + host).encode()
            self.wfile.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
        except (OSError, ValueError, IndexError):
            pass


class FakeBridgeClient:
    port = 0
    server_has_ipv6 = False
    use_mux = True
    connect_timeout = 5
    bytes_up = bytes_down = 0
    account_info = {}

    def __init__(self, *args, **kwargs):
        pass

    def test(self):
        pass

    def describe_account(self):
        return "test"

    def available_update(self):
        return None

    def start(self):
        return self.port

    def wait_ready(self, timeout=0):
        return True

    def stop(self):
        pass


def powershell(script):
    return subprocess.run(["powershell", "-NoProfile", "-Command", script], capture_output=True, text=True).stdout.strip()


def singbox_pids():
    import psutil
    return [p.pid for p in psutil.process_iter(["name"]) if (p.info["name"] or "").lower() == "sing-box.exe"]


@unittest.skipUnless(ENABLED, "needs TAPIK_WINDOWS_TUNNEL_SMOKE=1 on Windows")
class WholeSystem(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.chdir(ROOT)
        sys.path.insert(0, str(ROOT))
        for name, data in (("settings.json", {"route_mode": "full", "anti_leak": True, "kill_switch": False,
                                              "auto_update_check": False}),
                           ("profiles.json", [{"name": "ci", "protocol": "Tapik Bridge", "server": "203.0.113.7",
                                               "port": "443", "username": "u", "password": "p"}])):
            if os.path.exists(name):
                raise unittest.SkipTest(f"{name} exists: this is a real installation")
            Path(name).write_text(json.dumps(data), encoding="utf-8")
            cls.addClassCleanup(os.remove, name)
        cls.exit = socketserver.ThreadingTCPServer(("127.0.0.1", 0), FakeBridgeExit)
        cls.exit.daemon_threads = True
        FakeBridgeClient.port = cls.exit.server_address[1]
        threading.Thread(target=cls.exit.serve_forever, daemon=True).start()
        cls.addClassCleanup(cls.exit.shutdown)
        import vpn_client
        cls.mod = vpn_client
        for target, value in (("BridgeClient", FakeBridgeClient),):
            patcher = patch.object(vpn_client, target, value)
            patcher.start()
            cls.addClassCleanup(patcher.stop)
        cls.dialogs = []
        for name in ("showerror", "showinfo"):
            patcher = patch.object(vpn_client.messagebox, name, lambda title, text="", **k: cls.dialogs.append(text))
            patcher.start()
            cls.addClassCleanup(patcher.stop)
        for name in ("update_public_ip", "auto_doctor"):
            patcher = patch.object(vpn_client.VPNClientApp, name, lambda self, *a, **k: None)
            patcher.start()
            cls.addClassCleanup(patcher.stop)

    def setUp(self):
        self.dialogs.clear()
        self.lines = []
        self.app = self.mod.VPNClientApp()
        original = self.app._queue_log
        self.app._queue_log = lambda m: (self.lines.append(str(m)), print("   ", m, flush=True), original(m))
        self.app.select_profile(0)
        self.addCleanup(self.close)

    def close(self):
        app = self.app
        if not app.quitting:
            app.quit_app()
        deadline = time.time() + 20
        while time.time() < deadline:
            try:
                app.update()
            except Exception:
                break
            time.sleep(0.02)
        powershell("Get-NetFirewallRule -DisplayName 'MyVPN_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule")
        subprocess.run(["taskkill", "/F", "/IM", "sing-box.exe"], capture_output=True)

    def pump(self, condition, timeout):
        deadline = time.time() + timeout
        while time.time() < deadline:
            self.app.update()
            if condition():
                return True
            time.sleep(0.02)
        return False

    def idle(self):
        return not (self.app.is_connecting or self.app.is_connected or self.app.is_disconnecting)

    def connect(self):
        self.app.toggle_connection()
        self.pump(lambda: self.app.is_connected or not self.app.is_connecting, 60)
        self.assertTrue(self.app.is_connected, "\n".join(self.lines[-15:]))

    def disconnect(self):
        self.app.toggle_connection()
        self.assertTrue(self.pump(self.idle, 40), "disconnect did not finish")

    def fetch(self):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        result = []

        def work():
            for _ in range(10):
                try:
                    result.append(opener.open(f"http://{NAME}/", timeout=5).read().decode())
                    return
                except OSError as error:
                    last = error
                    time.sleep(0.5)
            result.append(repr(last))
        threading.Thread(target=work, daemon=True).start()
        self.pump(lambda: result, 60)
        return result[0] if result else "timeout"

    def assert_clean(self):
        self.assertEqual(singbox_pids(), [])
        self.assertEqual(powershell("(Get-NetFirewallRule -DisplayName 'MyVPN_*' -EA SilentlyContinue).DisplayName"), "")
        self.assertEqual(powershell("(Get-NetAdapter -Name 'MyVPN_TUN' -EA SilentlyContinue).Name"), "")
        self.assertEqual(powershell("(Get-NetRoute -EA SilentlyContinue | ? InterfaceAlias -eq 'MyVPN_TUN').DestinationPrefix"), "")

    def test_repeated_connect_and_disconnect(self):
        for _ in range(4):
            self.connect()
            self.assertEqual(self.fetch(), "via-bridge " + NAME)
            self.assertEqual(len(singbox_pids()), 1)
            self.disconnect()
            self.assert_clean()


if __name__ == "__main__":
    unittest.main()
