"""Windows explicit direct Smart DNS preview and one-shot test gates (no real OS mutation)."""
import json
import os
import tempfile
import types
import unittest
from unittest.mock import AsyncMock, Mock, patch

from tapik_bridge.direct_smartdns import DirectSmartDnsDenied
from tapik_bridge.windows_direct_smartdns import (
    DIRECT_PROFILE, WindowsDirectTest, preview_domain, profile_config, profile_settings,
    provider_label, windows_network_clear, _REQUIRED)


def profile():
    return {"name": "fixture", "protocol": DIRECT_PROFILE, "direct_smart_dns_provider": "Shecan",
            "direct_smart_dns": profile_settings(["example.org"], ["8.8.8.8"], "tcp", True, True)}


class ConfigAndGuardTests(unittest.TestCase):
    def test_profile_preview_and_provider_label(self):
        p = profile()
        self.assertTrue(profile_config(p).enabled)
        self.assertEqual(preview_domain(p, "A.Example.Org."), "a.example.org")
        self.assertEqual(provider_label(p), "شکن مستقیم (بدون بریج)")
        p.pop("direct_smart_dns_provider")
        self.assertNotIn("شکن", provider_label(p))
        for host in ("example.org.evil", "127.0.0.1", "https://example.org"):
            with self.assertRaises(DirectSmartDnsDenied):
                preview_domain(p, host)

    def test_profile_approval_independent_and_strict(self):
        for opts in ((False, True), (True, False), (1, True)):
            with self.assertRaises(DirectSmartDnsDenied):
                profile_settings(["example.org"], ["8.8.8.8"], "tcp", *opts)
        with self.assertRaises(DirectSmartDnsDenied):
            profile_config({"protocol": "Tapik Bridge", "smart_dns": {"domains": ["example.org"]}})

    def test_os_unknown_or_protection_never_clear(self):
        def check(data, returncode=0, stderr=""):
            return windows_network_clear(lambda cmd: types.SimpleNamespace(returncode=returncode,
                                                                            stderr=stderr,
                                                                            stdout=json.dumps(data)))
        safe = {k: True for k in _REQUIRED}
        self.assertTrue(check(safe))
        for key in _REQUIRED:
            for val in (False, None, 1):
                self.assertFalse(check({**safe, key: val}))
        self.assertFalse(check({k: v for k, v in safe.items() if k != "no_tapik_protection"}))
        self.assertFalse(check(safe, returncode=1))
        self.assertFalse(check(safe, stderr="unknown"))
        self.assertFalse(windows_network_clear(lambda cmd: (_ for _ in ()).throw(RuntimeError("fixture"))))


class OneShotTests(unittest.IsolatedAsyncioTestCase):
    async def test_denied_state_or_consent_never_constructs_connector(self):
        for app_ok, os_ok, consent in ((False, True, True), (True, False, True),
                                        (None, True, True), (True, None, True), (True, True, False)):
            probe = WindowsDirectTest(profile(), app_idle=lambda: app_ok, os_clear=lambda: os_ok,
                                      confirmed_this_attempt=consent)
            with patch("tapik_bridge.windows_direct_smartdns.DirectHTTPSConnector") as maker:
                with self.assertRaises(DirectSmartDnsDenied):
                    await probe.test_once("example.org")
                maker.assert_not_called()

    async def test_explicit_single_head_and_state_rechecked(self):
        probe = WindowsDirectTest(profile(), app_idle=lambda: True, os_clear=lambda: True,
                                  confirmed_this_attempt=True)
        result = object()
        connector = Mock()
        connector.fetch = AsyncMock(return_value=result)
        with patch("tapik_bridge.windows_direct_smartdns.DirectHTTPSConnector", return_value=connector) as maker:
            self.assertIs(await probe.test_once("example.org"), result)
        connector.fetch.assert_awaited_once_with("example.org", path="/", method="HEAD")
        state = maker.call_args.kwargs["state"]
        state().assert_safe()


class ActualGuiGuards(unittest.TestCase):
    """Loads the real Windows action bodies without GUI/Windows side effects."""

    def test_direct_profile_never_uses_vpn_startup(self):
        from test_regressions import app
        obj = app()
        obj._connect_vpn({"protocol": DIRECT_PROFILE})  # would access unset flags if not refused
        obj.connect_vpn({"protocol": DIRECT_PROFILE})   # would launch ordinary network recovery if not refused

    def test_manual_toggle_dispatches_only_test(self):
        from test_regressions import app
        obj = app()
        obj.selected_profile_idx = 0
        obj.profiles = [profile()]
        obj.is_connected = obj.is_connecting = obj.is_disconnecting = False
        obj.connection_worker = None
        obj.open_direct_smart_dns_test = Mock()
        obj.connect_vpn = Mock()
        obj.toggle_connection()
        obj.open_direct_smart_dns_test.assert_called_once_with(obj.profiles[0])
        obj.connect_vpn.assert_not_called()
        self.assertFalse(obj.is_connecting)
        self.assertFalse(obj.is_connected)

    def test_actual_app_state_protection_or_recovery_denies(self):
        from test_regressions import app, ns
        obj = app()
        obj.is_connected = obj.is_connecting = obj.is_disconnecting = obj.quitting = False
        obj.direct_smart_dns_running = False
        obj.ks_manager = types.SimpleNamespace(active=False, policy=types.SimpleNamespace(saved=None,error=None,path="unused.ks"))
        obj.leak_manager = types.SimpleNamespace(active=False,recovery_path="unused.leak")
        proxy = types.SimpleNamespace(saved=None,error=None,path="unused.proxy")
        with patch.dict(ns, _PROXY_STATE=proxy), patch("os.path.exists", return_value=False):
            self.assertTrue(obj._direct_test_idle())
            obj.ks_manager.active = True
            self.assertFalse(obj._direct_test_idle())
            obj.ks_manager.active = False
            obj.leak_manager.active = True
            self.assertFalse(obj._direct_test_idle())
            obj.leak_manager.active = False
            proxy.saved = {}
            self.assertFalse(obj._direct_test_idle())
            proxy.saved = None
            obj.direct_smart_dns_running = True
            self.assertFalse(obj._direct_test_idle())
            self.assertTrue(obj._direct_test_idle(reserved=True))
            obj.direct_smart_dns_cancelled = True
            self.assertFalse(obj._direct_test_idle(reserved=True))
