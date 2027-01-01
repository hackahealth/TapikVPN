"""Resolver availability must not force the selected default on all users."""
import asyncio
import copy
import functools
import os
import tempfile
import unittest
from unittest.mock import AsyncMock, Mock

from tapik_bridge import admin, smartdns_config
from tapik_bridge.client import BridgeClient
from tapik_bridge.protocol import BridgeError
from tapik_bridge.server import BridgeServer, generate_cert, build_ssl_context


class DefaultConfigTests(unittest.TestCase):
    def test_new_default_and_legacy_explicit_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "bridge.json")
            baseline = {"users": [{"name": "fixture", "password": "test-secret"}],
                        "unrelated": {"flag": True}}
            admin.save(path, baseline)
            self.assertEqual(admin.main(["--config", path, "smart-dns", "set", "--domain", "example.org",
                                         "--server", "8.8.8.8", "--provider-approved"]), 0)
            self.assertEqual(admin.load(path)["smart_dns"]["default_mode"], "off")
            self.assertEqual(admin.main(["--config", path, "smart-dns", "default", "on"]), 0)
            self.assertEqual(admin.load(path)["smart_dns"]["default_mode"], "on")
            # Preserve existing legacy default even when endpoints are edited.
            admin.save(path, {**baseline, "smart_dns": {"domains": ["example.org"], "servers": ["8.8.8.8"]}})
            self.assertIn("legacy", smartdns_config.describe(smartdns_config.current_policy(path)))
            smartdns_config.save_policy(path, ["example.com"], ["8.8.4.4"], approved=True)
            self.assertNotIn("default_mode", admin.load(path)["smart_dns"])
            smartdns_config.save_default(path, "off")
            smartdns_config.save_policy(path, ["example.org"], ["8.8.8.8"], approved=True)
            self.assertEqual(admin.load(path)["smart_dns"]["default_mode"], "off")
            self.assertEqual({k:v for k,v in admin.load(path).items() if k != "smart_dns"}, baseline)
            with open(path, "rb") as f:
                old = f.read()
            for mode in (True, "inherit", "", 1):
                with self.assertRaises(ValueError):
                    smartdns_config.save_policy(path, ["example.org"], ["8.8.8.8"],
                                                approved=True, default_mode=mode)
            with open(path, "rb") as f:
                self.assertEqual(f.read(), old)

    def test_default_requires_provider(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "bridge.json")
            admin.save(path, {"unrelated": True})
            with self.assertRaises(ValueError):
                smartdns_config.save_default(path, "on")
            self.assertEqual(admin.load(path), {"unrelated": True})


class DefaultSessionTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = t.name
        self.bridge = BridgeServer("unused.json")
        self.config = {"smart_dns": {"domains": ["example.org"], "servers": ["8.8.8.8"],
                                     "default_mode": "off"},
                       "users": [{"name": "allowed", "password": "test-password", "smart_dns_client_choice": True},
                                 {"name": "legacy", "password": "test-password"}]}
        self.reload(self.config)
        self.clients = []
        cert, key = os.path.join(self.root, "cert.pem"), os.path.join(self.root, "key.pem")
        generate_cert(cert, key)
        ctx, _ = build_ssl_context(cert, key)
        self.listener = await asyncio.start_server(functools.partial(self.bridge._handle,443),"127.0.0.1",0,ssl=ctx)
        self.port = self.listener.sockets[0].getsockname()[1]

    def reload(self, cfg):
        self.bridge.apply_config(cfg)
        self.bridge.smart_dns.resolve = AsyncMock(return_value=["8.8.4.4"])
        self.bridge.doh = Mock()
        self.bridge.doh.resolve = AsyncMock(return_value=["9.9.9.9"])

    async def asyncTearDown(self):
        for c in self.clients:
            await c.stop_async()
        for user in self.bridge.users.values():
            user.close_all()
        self.listener.close()
        await self.listener.wait_closed()
        await asyncio.sleep(.03)

    def client(self, user, mode, device):
        c=BridgeClient("127.0.0.1",self.port,user,"test-password",device_id=device,
                       smart_dns_mode=mode, connect_timeout=1,
                       known_hosts_path=os.path.join(self.root,"pins.json"),log=lambda _:None)
        self.clients.append(c)
        return c

    def session(self, user, device):
        return next(s for s in self.bridge.users[user].sessions if s.device == device)

    async def test_two_sessions_toggle_and_revoke(self):
        b=self.bridge
        legacy=self.client("legacy","inherit","legacy-off")
        selected=self.client("allowed","on","optin")
        legacy_ack=(await legacy.ping())["smart_dns"]
        selected_ack=(await selected.ping())["smart_dns"]
        self.assertEqual((legacy_ack["configured"],legacy_ack["default_mode"],legacy_ack["effective_mode"]),
                         (True,"off","off"))
        self.assertEqual((selected_ack["mode"],selected_ack["effective_mode"]),("on","on"))
        await legacy._get_session()
        await selected._get_session()
        inherited=self.session("legacy","legacy-off")
        explicit=self.session("allowed","optin")
        self.assertEqual(await b._lookup("example.org",443,session=inherited),["9.9.9.9"])
        self.assertEqual(await b._lookup("example.org",443,session=explicit),["8.8.4.4"])
        self.assertEqual(await b._resolve_udp("example.org",443,{},session=inherited),("9.9.9.9",443))
        self.assertIsNone(await b._resolve_udp("example.org",443,{},session=explicit))
        b.smart_dns.resolve.side_effect=OSError("provider failed")
        with self.assertRaises(OSError):
            await b._lookup("example.org",443,session=explicit)
        self.assertEqual(await b._lookup("example.org",443,session=inherited),["9.9.9.9"])

        cfg=copy.deepcopy(self.config)
        cfg["smart_dns"]["default_mode"]="on"
        self.reload(cfg)
        for old in (inherited,explicit):
            with self.assertRaises(OSError):
                await b._lookup("example.org",443,session=old)
        new_legacy=self.client("legacy","inherit","legacy-on")
        normal=self.client("allowed","off","optout")
        self.assertEqual((await new_legacy.ping())["smart_dns"]["effective_mode"],"on")
        await new_legacy._get_session()
        await normal._get_session()
        active_legacy=self.session("legacy","legacy-on")
        active_normal=self.session("allowed","optout")
        self.assertEqual(await b._lookup("example.org",443,session=active_legacy),["8.8.4.4"])
        self.assertEqual(await b._lookup("example.org",443,session=active_normal),["9.9.9.9"])
        cfg=copy.deepcopy(cfg)
        cfg["smart_dns"]["default_mode"]="off"
        cfg["users"][0]["smart_dns_client_choice"]=False
        self.reload(cfg)
        with self.assertRaises(OSError):
            await b._lookup("example.org",443,session=active_normal)
        with self.assertRaises(BridgeError):
            await self.client("allowed","on","revoked").ping()
        self.assertEqual(await b._lookup("example.org",443),["9.9.9.9"])

    async def test_invalid_default_reload_atomic(self):
        b=self.bridge
        old=b.smart_dns
        generation=b.smart_dns_generation
        user=b.users["allowed"]
        for invalid in (None,True,"inherit","ON",0):
            cfg=copy.deepcopy(self.config)
            cfg["smart_dns"]["default_mode"]=invalid
            cfg["users"][0]["smart_dns_client_choice"]=False
            with self.assertRaises(ValueError):
                b.apply_config(cfg)
            self.assertIs(b.smart_dns,old)
            self.assertIs(b.users["allowed"],user)
            self.assertTrue(user.smart_dns_client_choice)
            self.assertEqual(b.smart_dns_generation,generation)
