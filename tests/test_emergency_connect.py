"""Mock entry-point tests execute the actual Windows methods without opening sockets."""
import ast
import os
import pathlib
import subprocess
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import Mock

from tapik_bridge.emergency_connect import refusal_reason
from tapik_bridge.windows_egress import has_named_egress, LOCAL_MODE
from tapik_bridge.windows_direct_smartdns import DIRECT_PROFILE
from tapik_bridge.windows_direct_proxy_session import DIRECT_PROXY_PROFILE, is_direct_profile

SOURCE = pathlib.Path(__file__).resolve().parents[1] / "vpn_client.py"
TOR = {"name": "My Tor", "protocol": "Tor Network", "use_tun": True}
WG = {"name": "My WireGuard", "protocol": "WireGuard", "wg_conf": "[Interface]"}
SETTINGS = {"kill_switch":True,"anti_leak":True,"bypass_updates":False,"iran_direct":False,
            "route_mode":"full","split_mode":"Off","experimental_tor_fakeip":False}


def methods():
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "VPNClientApp")
    names = {"emergency_connect", "_emergency_refusal", "toggle_connection", "connect_vpn",
             "_connect_vpn", "_connect_tor", "_require_exe", "_services_mode", "_inject_split_tunneling"}
    selected = ast.Module(body=[n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name in names],
                          type_ignores=[])
    state = {"messagebox": Mock(), "os":os, "threading":Mock(), "tempfile":tempfile,
             "time":types.SimpleNamespace(sleep=Mock()), "subprocess":subprocess,
             "CREATE_NO_WINDOW":0,"is_admin":lambda:True,"has_named_egress":has_named_egress,
             "LOCAL_MODE":LOCAL_MODE,"DIRECT_SMART_DNS_PROFILE":DIRECT_PROFILE,"DIRECT_PROXY_PROFILE":DIRECT_PROXY_PROFILE,"is_direct_profile":is_direct_profile,"_PROXY_STATE":types.SimpleNamespace(saved=None,error=None)}
    exec(compile(selected,str(SOURCE),"exec"),state)
    return state


class EmergencyGate(unittest.TestCase):
    def test_explicit_supported_profiles(self):
        for profile in (TOR,WG):
            self.assertEqual(refusal_reason(profile,SETTINGS,locked=False,admin=True,runtime_ready=True),"")
        for profile in ({}, dict(TOR,use_tun=False),{"name":"x","protocol":"Tapik Bridge"},
                        {"name":"x","protocol":"HTTP Proxy"},{"name":"x","protocol":"Sing-box JSON"}):
            self.assertTrue(refusal_reason(profile,SETTINGS,locked=False,admin=True,runtime_ready=True))

    def test_existing_locks_and_no_unsafe_defaults(self):
        for overrides in ({"kill_switch":False},{"bypass_updates":True},{"iran_direct":True},
                          {"experimental_tor_fakeip":True},{"split_mode":"Whitelist"},{"route_mode":"services"},
                          {"anti_leak":False}):
            self.assertTrue(refusal_reason(TOR,{**SETTINGS,**overrides},locked=False,admin=True,runtime_ready=True))
        for locked,admin,ready in ((True,True,True),(False,False,True),(False,True,False)):
            self.assertTrue(refusal_reason(TOR,SETTINGS,locked=locked,admin=admin,runtime_ready=ready))


class ActualEntryPoint(unittest.TestCase):
    def setUp(self):
        self.ns = methods()
        self.app = types.SimpleNamespace(is_connected=False,is_connecting=False,is_disconnecting=False,
                                         selected_profile_idx=0,profiles=[dict(TOR)],settings=dict(SETTINGS),
                                         ks_manager=types.SimpleNamespace(active=False,policy=types.SimpleNamespace(saved=None,error=None),
                                                                         disable=Mock()),
                                         leak_manager=types.SimpleNamespace(active=False,disable_protection=Mock()),
                                         _find_exe=Mock(return_value="existing-runtime.exe"),log=Mock(),
                                         connection_worker=None,btn_connect=Mock(),lbl_connection_hint=Mock(),lbl_status=Mock(),
                                         connect_vpn=Mock())
        for name in ("_emergency_refusal","emergency_connect","toggle_connection"):
            setattr(self.app,name,types.MethodType(self.ns[name],self.app))

    def test_default_no_attempt_when_user_declines(self):
        self.ns["messagebox"].askyesno.return_value=False
        self.app.emergency_connect()
        self.ns["threading"].Thread.assert_not_called()
        self.assertFalse(self.app.is_connecting)

    def test_selected_exact_snapshot_and_no_auto_override(self):
        self.app.auto_override = {"protocol":"HTTP Proxy"}
        self.ns["messagebox"].askyesno.return_value=True
        self.app.emergency_connect()
        self.assertTrue(self.app.is_connecting)
        kwargs=self.ns["threading"].Thread.call_args.kwargs
        self.assertEqual(kwargs["args"],(TOR,))
        self.assertEqual(kwargs["kwargs"],{"emergency":True})
        self.assertIn("My Tor",self.ns["messagebox"].askyesno.call_args.args[1])
        self.assertIsNone(self.app.auto_override)

    def test_changed_profile_requires_fresh_consent(self):
        def mutate(*args):
            self.app.profiles[0] = dict(WG)
            return True
        self.ns["messagebox"].askyesno.side_effect=mutate
        self.app.emergency_connect()
        self.ns["threading"].Thread.assert_not_called()

    def test_locked_preflight_refuses_without_unlock(self):
        self.app.ks_manager.active=True
        self.app.emergency_connect()
        self.ns["messagebox"].askyesno.assert_not_called()
        self.ns["threading"].Thread.assert_not_called()
        self.app.ks_manager.disable.assert_not_called()

    def test_worker_checks_lock_before_connection(self):
        self.app.ks_manager.active=True
        self.app.fail_connect=Mock()
        self.app._connect_vpn=Mock()
        self.ns["connect_vpn"](self.app,TOR,emergency=True)
        self.app._connect_vpn.assert_not_called()
        self.app.fail_connect.assert_called_once()
        self.app.ks_manager.disable.assert_not_called()

    def test_no_runtime_auto_install(self):
        self.app.emergency_active=True
        self.app.cancel_requested=False
        self.app._find_exe.return_value=None
        self.app._auto_install=Mock()
        self.assertIsNone(self.ns["_require_exe"](self.app,"missing.exe","tor"))
        self.app._auto_install.assert_not_called()

    def test_tor_bootstrap_missing_singbox_does_not_fall_back(self):
        self.app.emergency_active=True
        self.app.cancel_requested=False
        self.app.temp_files=[]
        self.app._require_exe=Mock(side_effect=["tor.exe",None])
        self.app._launch_process=Mock(return_value=types.SimpleNamespace(stdout=["Bootstrapped 100%"]))
        self.app._stop_tor_completely=Mock()
        self.app._cleanup_temp_files=Mock()
        self.app.fail_connect=Mock()
        self.app._connect_tor_system_proxy=Mock()
        self.app.set_disconnected_ui=Mock()
        with tempfile.TemporaryDirectory() as d:
            orig=os.getcwd()
            try:
                os.chdir(d)
                self.ns["_connect_tor"](self.app,TOR)
            finally:
                os.chdir(orig)
                for path in self.app.temp_files:
                    pathlib.Path(path).unlink(missing_ok=True)
        self.app._connect_tor_system_proxy.assert_not_called()
        self.app.fail_connect.assert_called_once()
        self.app._stop_tor_completely.assert_called_once()

    def test_emergency_does_not_apply_changed_split_settings(self):
        self.app.emergency_active=True
        self.app.settings["split_mode"]="Whitelist (Only Selected Apps)"
        self.app.settings["route_mode"]="services"
        self.app.settings["split_apps"]=["app.exe"]
        config={"route":{"final":"proxy"}}
        self.assertFalse(self.ns["_services_mode"](self.app))
        self.assertEqual(self.ns["_inject_split_tunneling"](self.app,config),{"route":{"final":"proxy"}})
