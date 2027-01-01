"""Portable Windows profile and isolated connection-path tests."""
import ast
import json
import platform
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from tapik_bridge.client import BridgeClient, BridgeError
from tapik_bridge.windows_direct_smartdns import DIRECT_PROFILE
from tapik_bridge.windows_direct_proxy_session import DIRECT_PROXY_PROFILE, is_direct_profile
from tapik_bridge.windows_egress import (
    PROFILE_KEY, LOCAL_MODE, NamedEgressCancelled, consent_text, current_scope, has_named_egress,
    preview, profile_mode, route_for_profile, save_profile_mode, save_profile_route, start_named_proxy,
)

VPN_SOURCE = None

def profile(**overrides):
    return dict(protocol="Tapik Bridge", name="fixture", server="127.0.0.1", port=443,
                username="fixture", password="fixture", bridge_tls=True,
                bridge_transport="tapik", bridge_smart_dns="inherit", use_tun=False,
                **{PROFILE_KEY:"office"}) | overrides

def fake_client(**overrides):
    client = Mock()
    client.test.return_value = {"egress":{"version":1,"accepted":True,"route":"office",
                                        "transport":"tcp-ip-only"}}
    client.available_update.return_value = None
    client.start.return_value = 31337
    client.negotiated_egress = {"route":"office", "transport":"tcp-ip-only"}
    for key,value in overrides.items():
        setattr(client,key,value)
    return client

def start(client, prof=None, **kwargs):
    return start_named_proxy(prof if prof is not None else profile(),
        known_hosts_path="fixture", log=lambda x:None, **({"confirmed":True,
        "factory":Mock(return_value=client)} | kwargs))

class ProfileTests(unittest.TestCase):
    def test_selection_roundtrip(self):
        for mode in ("inherit","off","on","named"):
            result=save_profile_mode(profile(), mode, "office")
            self.assertEqual(profile_mode(json.loads(json.dumps(result))), mode)
            self.assertEqual(result[PROFILE_KEY], "office" if mode=="named" else "")
            self.assertEqual(result["bridge_smart_dns"],"inherit" if mode=="named" else mode)
    def test_legacy_missing_blank_and_null(self):
        for value in (None,""):
            p=profile(**{PROFILE_KEY:value})
            self.assertIsNone(route_for_profile(p))
        p=profile()
        del p[PROFILE_KEY]
        self.assertIsNone(route_for_profile(p))
        self.assertEqual(profile_mode(p),"inherit")
    def test_named_rejects_invalid_and_unsupported_profiles(self):
        for overrides in ({PROFILE_KEY:"https://invalid"},{PROFILE_KEY:" office"},
                          {PROFILE_KEY:False},{PROFILE_KEY:[]},
                          {"bridge_tls":False},{"bridge_transport":"vless"},
                          {"protocol":"Tor"},{"bridge_smart_dns":"on"},{"bridge_smart_dns":"off"},
                          {"use_tun":True}):
            with self.subTest(overrides=overrides):
                self.assertTrue(has_named_egress(profile(**overrides)))
                with self.assertRaises(ValueError):
                    route_for_profile(profile(**overrides))
                self.assertEqual(profile_mode(profile(**overrides)), "invalid")
    def test_incomplete_named_selection(self):
        with self.assertRaises(ValueError):
            save_profile_mode(profile(),"named","")
        with self.assertRaises(ValueError):
            save_profile_mode(profile(),"bad")
        self.assertIn("local SOCKS", preview(profile()))
        self.assertIn("Any local process",consent_text("office"))
    def test_factory_contract_and_scope(self):
        c=fake_client()
        factory=Mock(return_value=c)
        self.assertEqual(start(c, factory=factory),(c,31337,"tcp-ip-only"))
        kw=factory.call_args.kwargs
        self.assertEqual((kw["listen_host"],kw["listen_port"],kw["egress_route"]),("127.0.0.1",0,"office"))
        self.assertTrue(kw["use_tls"])
        self.assertTrue(kw["use_mux"])
        self.assertEqual(kw["smart_dns_mode"],"inherit")
        self.assertNotIn("connect_host",kw)
        c.stop.assert_not_called()
    def test_missing_consent(self):
        c=fake_client()
        factory=Mock(return_value=c)
        with self.assertRaises(BridgeError):
            start(c,confirmed=False,factory=factory)
        factory.assert_not_called()
    def test_wrong_old_denied_or_unknown_ack(self):
        for ack in ({}, {"egress":{"version":1,"accepted":False,"route":"office","transport":"tcp-ip-only"}},
                    {"egress":{"version":True,"accepted":True,"route":"office","transport":"tcp-ip-only"}},
                    {"egress":{"version":1,"accepted":True,"route":"other","transport":"tcp-ip-only"}},
                    {"egress":{"version":1,"accepted":True,"route":"office","transport":"other"}}):
            c=fake_client()
            c.test.return_value=ack
            with self.assertRaises(BridgeError):
                start(c)
            c.stop.assert_called_once()
            c.start.assert_not_called()
    def test_ping_is_not_live_mux_ack(self):
        for ack in (None, {"route":"other","transport":"tcp-ip-only"},
                    {"route":"office","transport":"unknown"}):
            c=fake_client(negotiated_egress=ack)
            with self.assertRaises(BridgeError):
                start(c)
            c.stop.assert_called_once()
    def test_mandatory_update_refused(self):
        c=fake_client()
        c.available_update.return_value=("fixture", True)
        with self.assertRaises(BridgeError):
            start(c)
        c.start.assert_not_called()
        c.stop.assert_called_once()
    def test_cancellation_before_during_after(self):
        for seq in ([True], [False,True], [False,False,True]):
            c=fake_client()
            factory=Mock(return_value=c)
            with self.assertRaises(NamedEgressCancelled):
                start(c, factory=factory, cancelled=Mock(side_effect=seq))
            if seq[0]:
                factory.assert_not_called()
            else:
                c.stop.assert_called_once()
    def test_start_failure_stops(self):
        c=fake_client()
        c.start.side_effect=BridgeError("fixture")
        with self.assertRaises(BridgeError):
            start(c)
        c.stop.assert_called_once()
    def test_actual_client_scope_requires_live_mux(self):
        c=BridgeClient("127.0.0.1",443,"fixture","fixture",egress_route="office")
        self.assertIsNone(current_scope(c,"office"))
        c._mux=SimpleNamespace(closed=False,egress_transport="tcp-ip-tor-domain")
        self.assertEqual(current_scope(c,"office"),"tcp-ip-tor-domain")
        c._mux.closed=True
        self.assertIsNone(current_scope(c,"office"))

class WiringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source=VPN_SOURCE if VPN_SOURCE is not None else (Path(__file__).resolve().parents[1]/"vpn_client.py").read_text(encoding="utf-8")
        tree=ast.parse(source)
        methods={"connect_vpn","_connect_vpn","_connect_bridge","_connect_named_egress","toggle_connection","_cancel_named_proxy"}
        found=[node for item in tree.body if isinstance(item,ast.ClassDef)
               for node in item.body if isinstance(node,ast.FunctionDef) and node.name in methods]
        cls.ns={"has_named_egress":has_named_egress,"route_for_profile":route_for_profile,
                "scope_label":lambda v:v,"LOCAL_MODE":LOCAL_MODE,"BridgeClient":BridgeClient,
                "BridgeError":BridgeError,"NamedEgressCancelled":NamedEgressCancelled,
                "consent_text":consent_text,"BRIDGE_KNOWN_HOSTS_FILE":"fixture",
                "CLIENT_VERSION":"fixture","platform":platform,"threading":threading,
                "DIRECT_SMART_DNS_PROFILE":DIRECT_PROFILE,"DIRECT_PROXY_PROFILE":DIRECT_PROXY_PROFILE,"is_direct_profile":is_direct_profile}
        exec(compile(ast.Module(body=found,type_ignores=[]),"windows-wiring","exec"),cls.ns)
    def setUp(self):
        self.ns["messagebox"]=Mock()
        self.app=SimpleNamespace(active_proxy_mode=None,watchdog_stop=Mock(),settings={},
                                 cancel_requested=False,log=Mock(),after=Mock(),
                                 _named_egress_busy=Mock(return_value=False),
                                 bridge_client=None,_stop_bridge=Mock(),set_connected_ui=Mock(),
                                 set_disconnected_ui=Mock(),_connect_named_egress=Mock(),_connect_vpn=Mock())
    def test_named_handoff_and_no_legacy(self):
        self.ns["connect_vpn"](self.app,profile(),named_egress_confirmed=True)
        self.app._connect_named_egress.assert_called_once_with(profile(),True)
        self.app._connect_vpn.assert_not_called()
        self.ns["_connect_vpn"](self.app,profile())
        self.ns["_connect_bridge"](self.app,profile())
        self.assertEqual(self.app.log.call_count,2)
    def test_emergency_cannot_execute_named(self):
        self.ns["connect_vpn"](self.app,profile(),named_egress_confirmed=True,emergency=True)
        self.app._connect_named_egress.assert_called_once_with(profile(),False)
    def test_direct_test_reservation_blocks_named_handoff(self):
        self.app.direct_smart_dns_running = True
        self.ns["connect_vpn"](self.app, profile(), named_egress_confirmed=True)
        self.app._connect_named_egress.assert_not_called()
        self.app._connect_vpn.assert_not_called()

    def test_named_ui_path_only(self):
        c=fake_client()
        helper=Mock(return_value=(c,31337,"tcp-ip-only"))
        self.ns["start_named_proxy"]=helper
        self.ns["_connect_named_egress"](self.app,profile(),True)
        self.assertIs(self.app.bridge_client,c)
        self.assertEqual(self.app.active_proxy_mode,LOCAL_MODE)
        self.app.set_connected_ui.assert_called_once()
        self.app._stop_bridge.assert_not_called()
        self.app._connect_vpn.assert_not_called()
        self.assertTrue(helper.call_args.kwargs["confirmed"])
    def test_busy_failure_no_existing_bridge_stopped(self):
        self.app.bridge_client=fake_client()
        self.app._named_egress_busy.return_value=True
        self.ns["_connect_named_egress"](self.app,profile(),True)
        self.app.bridge_client.stop.assert_not_called()
        self.app._stop_bridge.assert_not_called()
        self.app.set_disconnected_ui.assert_called_once_with(stop_bridge=False,named_attempt=True)
    def test_no_manual_consent_no_worker(self):
        self.app.is_connected=self.app.is_connecting=self.app.is_disconnecting=False
        self.app.selected_profile_idx=0
        self.app.profiles=[profile()]
        self.ns["messagebox"].askyesno.return_value=False
        self.ns["toggle_connection"](self.app)
        self.assertFalse(self.app.is_connecting)
        self.assertIsNone(self.app.active_proxy_mode)
    def test_named_cancel_does_not_use_general_disconnect(self):
        self.app.bridge_client=fake_client(egress_route="office")
        self.ns["_cancel_named_proxy"](self.app)
        self.app._stop_bridge.assert_called_once()
        self.app.set_disconnected_ui.assert_called_once_with(stop_bridge=False)
        self.assertTrue(self.app.cancel_requested)

if __name__=="__main__":
    unittest.main()
