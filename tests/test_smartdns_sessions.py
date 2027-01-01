"""Authenticated Smart DNS session choice on real local Bridge TLS/MUX connections."""
import asyncio
import functools
import os
import tempfile
import unittest
from unittest.mock import AsyncMock, Mock

from tapik_bridge import admin
from tapik_bridge.client import BridgeClient
from tapik_bridge.protocol import BridgeError
from tapik_bridge.server import BridgeServer, User, Session, generate_cert, build_ssl_context
from tapik_bridge.smartdns import SmartDNS


class SessionChoiceTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.s = BridgeServer("unused.json")
        self.s.apply_config({"smart_dns": {"domains": ["example.org"], "servers": ["8.8.8.8"]},
                             "users": [{"name": "allowed", "password": "test-password", "smart_dns_client_choice": True},
                                       {"name": "legacy", "password": "test-password"}]})
        self.s.smart_dns.resolve = AsyncMock(return_value=["8.8.4.4"])
        self.s.doh = Mock()
        self.s.doh.resolve = AsyncMock(return_value=["9.9.9.9"])
        self.clients = []
        cert, key = os.path.join(self.tmp.name, "cert.pem"), os.path.join(self.tmp.name, "key.pem")
        generate_cert(cert, key)
        ctx, _ = build_ssl_context(cert, key)
        self.listener = await asyncio.start_server(functools.partial(self.s._handle, 443), "127.0.0.1", 0, ssl=ctx)
        self.port = self.listener.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        for client in self.clients:
            await client.stop_async()
        for user in self.s.users.values():
            user.close_all()
        self.listener.close()
        await self.listener.wait_closed()
        await asyncio.sleep(0.03)

    def client(self, mode="inherit", user="allowed", device="a"):
        client = BridgeClient("127.0.0.1", self.port, user, "test-password",
                              device_id=device, smart_dns_mode=mode, connect_timeout=1,
                              known_hosts_path=os.path.join(self.tmp.name, "pins.json"), log=lambda _: None)
        self.clients.append(client)
        return client

    async def test_two_authenticated_sessions_are_isolated(self):
        selected, normal = self.client("on", device="a"), self.client("off", device="b")
        self.assertEqual((await selected.ping())["smart_dns"]["mode"], "on")
        await selected._get_session()
        await normal._get_session()
        sessions = {x.device: x for x in self.s.users["allowed"].sessions}
        self.assertEqual(set(sessions), {"a", "b"})
        a, b = sessions["a"], sessions["b"]
        self.assertEqual(await self.s._lookup("example.org", 443, session=a), ["8.8.4.4"])
        self.assertEqual(await self.s._lookup("example.org", 443, session=b), ["9.9.9.9"])
        self.assertEqual(await self.s._lookup("other.org", 443, session=a), ["9.9.9.9"])
        self.assertIsNone(await self.s._resolve_udp("example.org", 443, {}, session=a))
        self.assertEqual(await self.s._resolve_udp("example.org", 443, {}, session=b), ("9.9.9.9", 443))
        self.assertEqual(await self.s._lookup("example.org", 443), ["8.8.4.4"])
        # A permission revocation must not silently turn a negotiated session into inherit.
        self.s.users["allowed"].smart_dns_client_choice = False
        with self.assertRaises(OSError):
            await self.s._lookup("example.org", 443, session=a)
        with self.assertRaises(OSError):
            await self.s._lookup("example.org", 443, session=b)

    async def test_permission_and_unavailable_rejections(self):
        with self.assertRaises(BridgeError):
            await self.client("on", user="legacy").ping()
        with self.assertRaises(BridgeError):
            await self.client("off", user="legacy")._get_session()
        legacy = self.client(user="legacy")
        await legacy._get_session()
        self.s.smart_dns = None
        with self.assertRaises(BridgeError):
            await self.client("on")._get_session()

    async def test_tcp_mux_uses_selected_session(self):
        async def echo(reader, writer):
            try:
                data = await reader.read(4096)
                writer.write(data)
                await writer.drain()
            finally:
                writer.close()
        listener = await asyncio.start_server(echo, "127.0.0.1", 0)
        port = listener.sockets[0].getsockname()[1]
        seen = []
        async def target(host, requested_port, session=None):
            seen.append((host, await self.s._lookup(host, requested_port, session=session)))
            return await asyncio.open_connection("127.0.0.1", port)
        self.s._open_target = target
        try:
            for mode, ip in (("on", "8.8.4.4"), ("off", "9.9.9.9")):
                client = self.client(mode, device=mode)
                stream = await client._open_stream(host="example.org", port=443)
                await stream.write(b"test")
                self.assertEqual(await asyncio.wait_for(stream.read(), 2), b"test")
                stream.close()
                self.assertEqual(seen[-1], ("example.org", [ip]))
        finally:
            listener.close()
            await listener.wait_closed()

    async def test_old_server_cannot_silently_ignore_explicit_choice(self):
        explicit = self.client("on")
        for info in ({}, {"smart_dns": {"version": 1, "mode": "off", "client_choice": True, "configured": True}}):
            with self.assertRaises(BridgeError):
                explicit._validate_smart_dns_choice(info)
        explicit._get_session = AsyncMock(return_value=None)
        explicit._open_bridge = AsyncMock()
        with self.assertRaises(BridgeError):
            await explicit._open_stream(host="example.org", port=443)
        explicit._open_bridge.assert_not_awaited()
        default = self.client()
        default._validate_smart_dns_choice({})  # old client behavior unchanged

    def test_grant_via_admin_cli_preserves_existing_account(self):
        path = os.path.join(self.tmp.name, "users.json")
        admin.save(path, {"users": [{"name": "test", "password": "fixture", "quota_gb": 2}]})
        self.assertEqual(admin.main(["--config", path, "set", "test", "--smart-dns-choice", "on"]), 0)
        self.assertEqual(admin.load(path)["users"][0], {"name": "test", "password": "fixture",
                                                       "quota_gb": 2, "smart_dns_client_choice": True})
        self.assertEqual(admin.main(["--config", path, "set", "test", "--smart-dns-choice", "off"]), 0)
        self.assertIs(admin.load(path)["users"][0]["smart_dns_client_choice"], False)

    def test_explicit_selection_requires_tls_and_mux(self):
        for kwargs in ({"use_tls": False}, {"use_mux": False}):
            with self.assertRaises(ValueError):
                BridgeClient("127.0.0.1", self.port, "allowed", "test-password",
                             smart_dns_mode="on", **kwargs)
