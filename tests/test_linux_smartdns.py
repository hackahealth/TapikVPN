"""Linux profile Smart DNS selection: authenticated preflight before network changes."""
import asyncio
import functools
import json
import os
import tempfile
import unittest
from unittest.mock import AsyncMock, Mock, patch

from tapik_bridge import linux_client as lc
from tapik_bridge.protocol import BridgeError
from tapik_bridge.server import BridgeServer, generate_cert, build_ssl_context


def profile(**changes):
    return {**lc.PROFILE_TEMPLATE, "server": "127.0.0.1", "username": "fixture",
            "password": "test-password", **changes}


class ProfileChoice(unittest.TestCase):
    def test_template_and_legacy_defaults(self):
        self.assertEqual(lc.PROFILE_TEMPLATE["smart_dns_mode"], "inherit")
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "profile.json")
            p = profile()
            p.pop("smart_dns_mode")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(p, f)
            self.assertEqual(lc.load_profile(path)["smart_dns_mode"], "inherit")

    def test_invalid_choice_and_plain_tls_rejected(self):
        for val in ("auto", "", None, 1, True, {"mode": "on"}):
            with self.assertRaises(SystemExit):
                lc.smart_dns_mode(profile(smart_dns_mode=val))
        for val in (False, "true", None):
            with self.assertRaises(SystemExit):
                lc.smart_dns_mode(profile(smart_dns_mode="on", tls=val))
        self.assertEqual(lc.smart_dns_mode(profile(tls=False)), "inherit")

    def test_client_receives_explicit_choice(self):
        with patch.object(lc, "BridgeClient") as maker, patch.object(lc, "ln_device_id", return_value="fixture"):
            lc._bridge_client(profile(smart_dns_mode="off"), ["127.0.0.1"])
        self.assertEqual(maker.call_args.kwargs["smart_dns_mode"], "off")
        self.assertTrue(maker.call_args.kwargs["use_tls"])
        self.assertEqual(maker.call_args.kwargs["connect_host"], "127.0.0.1")

    def test_preflight_requires_actual_acknowledged_mux_and_closes(self):
        probe = Mock()
        probe.ping = AsyncMock(return_value={"smart_dns": {"mode": "on"}})
        probe.available_update.return_value = None
        probe._get_session = AsyncMock(return_value=None)
        probe.stop_async = AsyncMock()
        with patch.object(lc, "_bridge_client", return_value=probe):
            with self.assertRaises(BridgeError):
                lc.preflight_smart_dns(profile(smart_dns_mode="on"), ["127.0.0.1"])
        probe._get_session.assert_awaited_once()
        probe.stop_async.assert_awaited_once()
        probe.start.assert_not_called()

    def test_denied_preflight_never_cleans_or_removes_existing_lock(self):
        with patch.object(lc, "require_root"), patch.object(lc.ln, "load_state", return_value={}), patch.object(
                lc, "preflight_smart_dns", side_effect=BridgeError("fixture denied")), patch.object(
                lc, "clean") as clean, patch.object(lc, "cleanup") as cleanup, patch.object(lc, "connect") as connect:
            self.assertEqual(lc.run_connected(profile(smart_dns_mode="on")), 2)
        clean.assert_not_called()
        cleanup.assert_not_called()
        connect.assert_not_called()

    def test_connect_preflight_precedes_singbox_dns_and_nft_changes(self):
        with patch.object(lc, "held_session", return_value={}), patch.object(lc, "resolve_bridge_ips",
                return_value=["127.0.0.1"]), patch.object(lc, "preflight_smart_dns",
                side_effect=BridgeError("old server")), patch.object(lc, "ensure_singbox") as binary, patch.object(
                lc, "direct_public_ip") as direct_ip, patch.object(lc.ln, "nft_apply") as nft, patch.object(
                lc, "_bridge_client") as connection:
            with self.assertRaises(BridgeError):
                lc.connect(profile(smart_dns_mode="off"))
        binary.assert_not_called()
        direct_ip.assert_not_called()
        nft.assert_not_called()
        connection.assert_not_called()


class RealPreflight(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.s = BridgeServer("unused.json")
        self.s.apply_config({"smart_dns": {"domains": ["example.org"], "servers": ["8.8.8.8"]},
                             "users": [{"name": "fixture", "password": "test-password", "smart_dns_client_choice": True},
                                       {"name": "legacy", "password": "test-password"}]})
        self.s.smart_dns.resolve = AsyncMock(side_effect=AssertionError("no provider query allowed"))
        cert, key = os.path.join(self.tmp.name, "cert.pem"), os.path.join(self.tmp.name, "key.pem")
        generate_cert(cert, key)
        ctx, _ = build_ssl_context(cert, key)
        self.listener = await asyncio.start_server(functools.partial(self.s._handle, 443), "127.0.0.1", 0, ssl=ctx)
        self.port = self.listener.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        for user in self.s.users.values():
            user.close_all()
        self.listener.close()
        await self.listener.wait_closed()
        await asyncio.sleep(0.02)

    async def test_real_tls_mux_permission_and_old_ack(self):
        with patch.object(lc, "STATE_DIR", self.tmp.name), patch.object(lc, "ln_device_id", return_value="fixture-device"):
            for choice in ("on", "off"):
                p = profile(smart_dns_mode=choice, port=self.port)
                self.assertEqual(await asyncio.to_thread(lc.preflight_smart_dns, p, ["127.0.0.1"]), ["127.0.0.1"])
            with self.assertRaises(BridgeError):
                await asyncio.to_thread(lc.preflight_smart_dns, profile(smart_dns_mode="on", port=self.port,
                                                                       username="legacy"), ["127.0.0.1"])
            old = self.s._dns_negotiation
            # Emulate the capability being absent, rather than authenticating a
            # false acknowledgement. The Python client must refuse it.
            self.s._dns_negotiation = lambda user, hello: (None, {})
            try:
                with self.assertRaises(BridgeError):
                    await asyncio.to_thread(lc.preflight_smart_dns, profile(smart_dns_mode="on", port=self.port),
                                            ["127.0.0.1"])
            finally:
                self.s._dns_negotiation = old
            calls = 0
            def bad_mux(user, hello):
                nonlocal calls
                calls += 1
                status, info = old(user, hello)
                if calls == 2:
                    info["version"] = 0  # valid PING, incompatible MUX acknowledgement
                return status, info
            self.s._dns_negotiation = bad_mux
            try:
                with self.assertRaises(BridgeError):
                    await asyncio.to_thread(lc.preflight_smart_dns, profile(smart_dns_mode="on", port=self.port),
                                            ["127.0.0.1"])
            finally:
                self.s._dns_negotiation = old
            self.assertEqual(calls, 2)
        self.s.smart_dns.resolve.assert_not_awaited()
