"""Loopback TLS transport lifetime regression for disposable Smart DNS probes."""
import asyncio
import functools
import os
import tempfile
import unittest
from unittest.mock import patch

from tapik_bridge.client import BridgeClient
from tapik_bridge.protocol import BridgeError
from tapik_bridge.server import BridgeServer, generate_cert, build_ssl_context


class ClosedSmartDNSProbe(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.server = BridgeServer("unused.json")
        self.server.apply_config({"smart_dns": {"domains": ["example.org"], "servers": ["8.8.8.8"]},
                                  "users": [{"name": "allowed", "password": "fixture", "smart_dns_client_choice": True},
                                            {"name": "legacy", "password": "fixture"}]})
        cert, key = os.path.join(self.tmp.name, "cert.pem"), os.path.join(self.tmp.name, "key.pem")
        generate_cert(cert, key)
        ctx, _ = build_ssl_context(cert, key)
        self.listener = await asyncio.start_server(functools.partial(self.server._handle, 443), "127.0.0.1", 0, ssl=ctx)
        self.port = self.listener.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        for user in self.server.users.values():
            user.close_all()
        self.listener.close()
        await self.listener.wait_closed()
        await asyncio.sleep(.02)

    async def probe(self, *, user="allowed", password="fixture", expect_error=False):
        """Run each probe in a disposable worker loop, checking its real TLS socket before loop close."""
        def worker():
            client = BridgeClient("127.0.0.1", self.port, user, password, smart_dns_mode="on",
                                  known_hosts_path=os.path.join(self.tmp.name, "pins.json"),
                                  device_id="fixture-probe", connect_timeout=2, log=lambda _: None)
            sockets = []
            dial = client._connect_raced
            async def tracked(kwargs):
                reader, writer = await dial(kwargs)
                sockets.append(writer.get_extra_info("socket"))
                return reader, writer
            client._connect_raced = tracked
            async def verify():
                try:
                    if expect_error:
                        with self.assertRaises(BridgeError):
                            await client.ping()
                            await client._get_session()
                    else:
                        await client.ping()
                        self.assertIsNotNone(await client._get_session())
                finally:
                    await client.stop_async()
                self.assertTrue(sockets)
                self.assertTrue(all(sock.fileno() == -1 for sock in sockets),
                                [sock.fileno() for sock in sockets])
            asyncio.run(verify())
        await asyncio.to_thread(worker)

    async def test_success_ping_and_mux_release_sockets(self):
        await self.probe()

    async def test_denied_account_and_rejected_password_release_sockets(self):
        await self.probe(user="legacy", expect_error=True)
        await self.probe(password="wrong", expect_error=True)

    async def test_missing_ping_ack_and_incompatible_mux_release_sockets(self):
        original = self.server._dns_negotiation
        try:
            self.server._dns_negotiation = lambda user, hello: (None, {})
            await self.probe(expect_error=True)
            calls = 0
            def invalid_mux(user, hello):
                nonlocal calls
                calls += 1
                status, info = original(user, hello)
                if calls == 2:
                    info["version"] = 0
                return status, info
            self.server._dns_negotiation = invalid_mux
            await self.probe(expect_error=True)
            self.assertEqual(calls, 2)
        finally:
            self.server._dns_negotiation = original

    async def test_cancelled_mux_wait_releases_socket(self):
        original = self.server._serve_mux
        release = asyncio.Event()
        async def delayed(*args, **kwargs):
            await release.wait()
        self.server._serve_mux = delayed
        try:
            def worker():
                client = BridgeClient("127.0.0.1", self.port, "allowed", "fixture", smart_dns_mode="on",
                                      known_hosts_path=os.path.join(self.tmp.name, "pins.json"),
                                      connect_timeout=2, log=lambda _: None)
                sockets = []
                async def verify():
                    ready = asyncio.Event()
                    dial = client._open_ws
                    async def opened():
                        ws = await dial()
                        sockets.append(ws.writer.get_extra_info("socket"))
                        ready.set()
                        return ws
                    client._open_ws = opened
                    waiting = asyncio.create_task(client._get_session())
                    await asyncio.wait_for(ready.wait(), 3)
                    await asyncio.sleep(.01)
                    waiting.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await waiting
                    await client.stop_async()
                    self.assertTrue(sockets)
                    self.assertTrue(all(sock.fileno() == -1 for sock in sockets))
                asyncio.run(verify())
            await asyncio.to_thread(worker)
        finally:
            release.set()
            self.server._serve_mux = original
