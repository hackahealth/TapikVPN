"""sing-box lifecycle of the Windows client (issue #27); no Windows API is called."""
import os
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

from tapik_bridge import winproc
from test_regressions import app, ns


def child(code="import time;time.sleep(60)"):
    return subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)


class StopProcess(unittest.TestCase):
    def test_falls_back_to_kill_when_ctrl_c_is_ignored(self):
        p = child()
        self.assertTrue(winproc.stop_process(p, grace=0.2, send_ctrl_c=lambda _: True))
        self.assertIsNotNone(p.returncode)
        p.stdout.close()

    def test_reports_a_process_that_does_not_exit(self):
        def wait(timeout): raise subprocess.TimeoutExpired("x", timeout)
        def kill(): raise PermissionError("denied")
        p = types.SimpleNamespace(poll=lambda: None, wait=wait, kill=kill, pid=1)
        self.assertFalse(winproc.stop_process(p, force=True))

    def test_only_client_configs_are_recognised(self):
        temp = tempfile.gettempdir()
        mine = os.path.join(temp, "tmpab12.json")
        self.assertTrue(winproc.is_client_command(["sing-box.exe", "run", "-c", mine]))
        for other in (os.path.join(temp, "bridge_data", "tmpab.json"), os.path.join(temp, "engine.json")):
            self.assertFalse(winproc.is_client_command(["sing-box.exe", "run", "-c", other]))
        self.assertFalse(winproc.is_client_command(["sing-box.exe", "version"]))


class Session(unittest.TestCase):
    def session(self, code, protect=None):
        obj, seen = app(), []
        obj.cancel_requested = False
        obj.active_protocol, obj.active_proxy_mode, obj.active_process = "Tapik Bridge", "tun", None
        obj._require_exe = lambda *a: "sing-box.exe"
        real = child(code)
        obj._launch_process = lambda *a, **k: real
        obj._activate_post_connect_protections = protect or (lambda: None)
        obj._restore_network = lambda: seen.append("restored") or True
        obj._flush_fakeip_dns = obj._cleanup_temp_files = lambda: None
        obj.ks_manager = types.SimpleNamespace(active=False)
        obj.set_connected_ui = lambda: seen.append("connected")
        obj.set_disconnected_ui = lambda text="DISCONNECTED": seen.append(text)
        obj.fail_connect = lambda text, status="DISCONNECTED": seen.append((text, status))
        with patch.dict(ns, is_admin=lambda: True, PROCESS_JOB=types.SimpleNamespace(assign=lambda p: None)):
            obj._run_singbox("x.json")
        real.stdout.close()
        self.assertIsNotNone(real.poll(), "sing-box still running")
        self.assertIsNone(obj.active_process)
        return seen

    def test_failed_protection_does_not_leave_singbox_running(self):
        def protect(): raise RuntimeError("firewall refused")
        seen = self.session("import time;print('sing-box started',flush=True);time.sleep(60)", protect)
        self.assertNotIn("connected", seen)
        self.assertIn("restored", seen)
        self.assertIn("firewall refused", seen[-1][0])

    def test_startup_error_is_shown(self):
        seen = self.session("print('FATAL[0000] configure tun interface: Access is denied.')")
        self.assertIn("Access is denied", seen[-1][0])

    def test_drop_after_connecting(self):
        self.assertEqual(self.session("print('sing-box started')"), ["connected", "restored", "DISCONNECTED (DROPPED)"])

    def test_antileak_check_does_not_mix_parameter_sets(self):
        """Get-NetFirewallRule rejects -DisplayName together with -Enabled; that broke Whole system mode."""
        scripts = []
        def run(cmd):
            scripts.append(cmd[-1])
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")
        with patch.dict(ns, run_hidden=run, is_admin=lambda: True):
            ns["LeakProtectionManager"](lambda *a: None).enable_protection()
        self.assertNotRegex(" ".join(scripts), r"-DisplayName 'MyVPN_AL_\*' -Enabled")
        self.assertNotIn("-RemoteAddress '::/0'", " ".join(scripts))          # "One or more of the address prefixes is invalid"


if __name__ == "__main__":
    unittest.main()
