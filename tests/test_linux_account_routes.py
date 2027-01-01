"""Linux CLI / desktop account discovery and isolated named app proxy acceptance."""
import asyncio
import contextlib
import functools
import io
import json
import pathlib
import socket
import struct
import tempfile
import unittest
from unittest.mock import patch

from tapik_bridge import linux_client as lc
from tapik_bridge.protocol import BridgeError
from tapik_bridge.server import BridgeServer, build_ssl_context, generate_cert


class IsolatedRoutes(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = pathlib.Path(self.tmp.name)
        (self.dir/"device_id").write_text("linux-test-id")
        cert, key = str(self.dir/"cert"), str(self.dir/"key")
        generate_cert(cert,key)
        ctx,self.fp = build_ssl_context(cert,key)
        self.bridge = BridgeServer("unused.json")
        cfg = {"allow_private":True, "upstream_fallback":"block", "users":[{"name":"alice","password":"fixture-key"}],
               "egress_policy":{"enabled":True, "approved_routes":["direct"],
                                "users":{"alice":{"allowed":["direct"],"default":"direct"}}}}
        self.bridge.apply_config(cfg)
        await self.bridge.router.configure(cfg)
        self.listener = await asyncio.start_server(functools.partial(self.bridge._handle,443),"127.0.0.1",0,ssl=ctx)
        self.port = self.listener.sockets[0].getsockname()[1]
        self.profile = dict(lc.PROFILE_TEMPLATE,server="127.0.0.1",port=self.port,username="alice",password="fixture-key")
        self.path = self.dir/"profile.json"
        self.path.write_text(json.dumps(self.profile))
        self.pins = self.dir/"bridge_known_hosts.json"
        self.pins.write_text(json.dumps({f"127.0.0.1:{self.port}":self.fp}))
        for p in [patch.object(lc,"STATE_DIR",str(self.dir)),patch.object(lc,"STATE_PATH",str(self.dir/"state")),
                  patch.object(lc,"LOCAL_PORT",0)]:
            p.start(); self.addCleanup(p.stop)

    async def asyncTearDown(self):
        for user in self.bridge.users.values():
            user.close_all()
        self.listener.close()
        await self.listener.wait_closed()
        await self.bridge.router.close()
        await asyncio.sleep(.02)

    async def test_cli_authenticated_account_discovery_strict_catalog(self):
        # Exercise the real server catalog rather than injecting user.info(): the
        # server owns route eligibility and overwrites any descriptive metadata.
        from tapik_bridge.openvpn_egress import build_openvpn_egress
        import time
        cfg = {"allow_private":True, "upstream_fallback":"block",
               "users":[{"name":"alice","password":"fixture-key","quota_gb":1,"require_named_egress":True},
                        {"name":"bob","password":"fixture-private"}],
               "upstreams":[build_openvpn_egress("office", 1099, isolated=True)],
               "egress_policy":{"enabled":True,"approved_routes":["direct","office"],
                                "users":{"alice":{"allowed":["office"],"default":"office"},
                                         "bob":{"allowed":["direct"],"default":"direct"}}}}
        self.bridge.apply_config(cfg)
        await self.bridge.router.configure(cfg)
        user = self.bridge.users["alice"]
        user.used = user.quota - 1048576
        user.expires_at = time.time() + 4.5 * 86400
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = await asyncio.to_thread(lc.main, ["--profile",str(self.path),"account"])
        self.assertEqual(code,0)
        self.assertIn("OpenVPN via SOCKS5",out.getvalue())
        self.assertIn("1.00 MiB",out.getvalue())
        self.assertIn("5 روز",out.getvalue())
        self.assertNotIn("fixture-key",out.getvalue())
        self.assertNotIn("پیش‌فرض بریج",out.getvalue())
        self.assertNotIn("direct ·",out.getvalue())
        self.assertNotIn("fixture-private",out.getvalue())

    async def test_named_proxy_real_tls_auth_and_mux_without_tun(self):
        with patch.object(lc,"require_root",side_effect=AssertionError("unexpected privilege")):
            client = await asyncio.to_thread(lc.open_named_proxy,dict(self.profile,egress_route="direct"))
            try:
                self.assertEqual(client.listen_host,"127.0.0.1")
                self.assertGreater(client.listen_port,0)
                r,w = await asyncio.open_connection("127.0.0.1",client.listen_port)
                w.write(bytes.fromhex("050100")); await w.drain()
                self.assertEqual(await r.readexactly(2),bytes.fromhex("0500"))
                async def echo(reader,writer):
                    try:
                        word = await reader.readexactly(5)
                        writer.write(word); await writer.drain()
                    finally:
                        writer.close(); await writer.wait_closed()
                async with await asyncio.start_server(echo,"127.0.0.1",0) as target:
                    dest = target.sockets[0].getsockname()[1]
                    w.write(bytes.fromhex("05010001") + socket.inet_aton("127.0.0.1") + struct.pack("!H",dest))
                    await w.drain()
                    reply = await asyncio.wait_for(r.readexactly(10),2)
                    self.assertEqual(reply[:2],bytes.fromhex("0500"))
                    w.write(b"hello"); await w.drain()
                    self.assertEqual(await asyncio.wait_for(r.readexactly(5),2),b"hello")
                w.close(); await w.wait_closed()
            finally:
                await asyncio.to_thread(client.stop)

    async def test_revoked_route_no_pin_no_default_fallback(self):
        for route in ("unauthorized",):
            with self.assertRaises(BridgeError):
                await asyncio.to_thread(lc.open_named_proxy,dict(self.profile,egress_route=route))
        self.pins.unlink()
        with self.assertRaises(BridgeError):
            await asyncio.to_thread(lc.discover_account,self.profile)
        self.assertFalse(self.pins.exists())

    async def test_named_tun_refused_without_root_or_cleanup(self):
        with patch.object(lc,"require_root") as root,patch.object(lc,"clean") as clean:
            self.assertEqual(lc.run_connected(dict(self.profile,egress_route="direct")),2)
            root.assert_not_called(); clean.assert_not_called()
