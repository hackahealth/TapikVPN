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
import tempfile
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
    def __init__(self, *args, use_tls=True, **kwargs):
        # Match the real BridgeClient authentication contract. This local fixture
        # replaces remote I/O only; the client still exercises real TUN/process cleanup.
        self.use_tls = use_tls
        self.account_info = {}

    def test(self):
        return self.account_info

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


class FixtureContract(unittest.TestCase):
    def test_fake_bridge_models_authentication_contract(self):
        from tapik_bridge.client_route_catalog import account

        for tls in (True, False):
            with self.subTest(tls=tls):
                client = FakeBridgeClient("203.0.113.7", 443, "u", "p", use_tls=tls)
                self.assertIs(client.use_tls, tls)
                self.assertIsInstance(client.test(), dict)
                self.assertIs(client.test(), client.account_info)
                # A legacy/synthetic account without a route catalog must not
                # accidentally expose any enabled route in the account UI.
                self.assertEqual(account(client.test()).choices, ())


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
        print(powershell("Get-NetAdapter -Physical | ft Name,Status,InterfaceDescription | Out-String"), flush=True)
        sys.path.insert(0, str(ROOT))
        for name, data in (("settings.json", {"route_mode": "full", "anti_leak": True, "kill_switch": False,
                                              "auto_update_check": False}),
                           ("profiles.json", [{"name": "ci", "protocol": "Tapik Bridge", "server": "203.0.113.7",
                                               "port": "443", "username": "u", "password": "p"}])):
            if os.path.exists(name):
                raise unittest.SkipTest(f"{name} exists: this is a real installation")
            Path(name).write_text(json.dumps(data), encoding="utf-8")
            cls.addClassCleanup(os.remove, name)
        socketserver.ThreadingTCPServer.request_queue_size = 256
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
                app.winfo_exists()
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
        self.assertEqual([line for line in self.lines if "Recovery ERROR" in line], [])
        self.assertEqual(singbox_pids(), [])
        self.assertEqual(powershell("(Get-NetFirewallRule -DisplayName 'MyVPN_*' -EA SilentlyContinue).DisplayName"), "")
        self.assertEqual(powershell("(Get-NetAdapter -Name 'MyVPN_TUN' -EA SilentlyContinue).Name"), "")
        self.assertEqual(powershell("(Get-NetRoute -EA SilentlyContinue | ? InterfaceAlias -eq 'MyVPN_TUN').DestinationPrefix"), "")

    def test_repeated_connect_and_disconnect(self):
        for _ in range(4):
            self.connect()
            self.assertEqual(self.fetch(), "via-bridge " + NAME)
            self.assertEqual(len(singbox_pids()), 1)
            self.assertIn("MyVPN_AL_DNS_UDP", powershell("(Get-NetFirewallRule -DisplayName 'MyVPN_*').DisplayName"))
            self.disconnect()
            self.assert_clean()

    def test_failed_protection_stops_singbox_and_tells_why(self):
        with patch.object(self.app.leak_manager, "enable_protection", side_effect=RuntimeError("firewall refused")):
            self.app.toggle_connection()
            self.assertTrue(self.pump(self.idle, 60))
            self.assertTrue(self.pump(lambda: self.dialogs, 5))
        self.assertIn("firewall refused", self.dialogs[0])
        self.assert_clean()
        self.connect()                                       # and the next attempt works
        self.disconnect()
        self.assert_clean()

    def test_unexpected_singbox_exit_is_shown_and_cleaned(self):
        self.connect()
        subprocess.run(["taskkill", "/F", "/PID", str(singbox_pids()[0])], capture_output=True)
        self.assertTrue(self.pump(self.idle, 30))
        self.pump(lambda: False, 0.3)
        self.assertIn("DROPPED", self.app.lbl_status.cget("text"))
        self.assert_clean()

    def test_cancel_while_connecting(self):
        for delay in (0.5, 4, 6):
            self.app.toggle_connection()
            self.pump(lambda: not self.app.is_connecting, delay)
            self.app.toggle_connection()                     # cancel, or disconnect when it was faster
            self.assertTrue(self.pump(self.idle, 40))
            self.pump(lambda: not self.app.connection_worker.is_alive(), 20)
            self.assert_clean()

    def test_exit_while_connected(self):
        self.connect()
        self.close()
        self.assert_clean()

    def test_kill_switch_session_restores_the_firewall(self):
        state = ("Get-NetFirewallProfile | % { \"$($_.Name) $($_.Enabled) $($_.DefaultOutboundAction)\" }; "
                 "@(Get-NetFirewallRule -Direction Outbound -Action Allow -Enabled True).Count")
        before = powershell(state)
        self.app.settings["kill_switch"] = True
        self.connect()
        self.assertEqual(self.fetch(), "via-bridge " + NAME)
        self.disconnect()
        self.assert_clean()
        self.assertEqual(powershell(state), before)

    def start_singbox(self, folder, code="import subprocess,sys;subprocess.Popen(sys.argv[1:],creationflags=0x08000000)"):
        fd, path = tempfile.mkstemp(suffix=".json", dir=folder)
        with os.fdopen(fd, "w") as f:
            f.write('{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":0}]}')
        self.addCleanup(lambda: os.path.exists(path) and os.remove(path))
        subprocess.run([sys.executable, "-c", code, str(ROOT / "bin" / "sing-box.exe"), "run", "-c", path],
                       cwd=ROOT, timeout=30)
        time.sleep(1)

    def test_orphan_is_stopped_but_the_bridge_server_is_not(self):
        with tempfile.TemporaryDirectory(dir=ROOT, ignore_cleanup_errors=True) as bridge_data:
            self.start_singbox(bridge_data)
            bridge = singbox_pids()
            self.assertEqual(len(bridge), 1)
            self.start_singbox(None)
            self.assertEqual(len(singbox_pids()), 2)
            self.app._stop_orphans()
            self.assertEqual(singbox_pids(), bridge)
            subprocess.run(["taskkill", "/F", "/IM", "sing-box.exe"], capture_output=True)
            time.sleep(1)

    def test_singbox_dies_with_a_crashed_client(self):
        self.start_singbox(None, "import os,subprocess,sys,time;from tapik_bridge.winproc import ProcessJob;"
                           "j=ProcessJob();p=subprocess.Popen(sys.argv[1:],creationflags=0x08000000);j.assign(p);"
                           "time.sleep(1);assert p.poll() is None;os._exit(3)")
        self.assertEqual(singbox_pids(), [])

    def test_ctrl_c_is_enough_for_a_normal_stop(self):
        from tapik_bridge import winproc
        self.connect()
        with patch.object(self.app.active_process, "kill", side_effect=AssertionError("forced stop was needed")):
            self.assertTrue(winproc.stop_process(self.app.active_process))
        self.pump(self.idle, 30)


def load_tests(loader, tests, pattern):
    """TAPIK_TEST_SHARD=index/count runs every count-th test, so CI can use several machines."""
    index, count = map(int, os.environ.get("TAPIK_TEST_SHARD", "0/1").split("/"))
    names = loader.getTestCaseNames(WholeSystem)
    suite = unittest.TestSuite(WholeSystem(name) for name in names[index::count])
    if index == 0:
        suite.addTests(loader.loadTestsFromTestCase(FixtureContract))
    return suite


if __name__ == "__main__":
    unittest.main()
