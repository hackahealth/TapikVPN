"""Actual authenticated Tapik TLS/MUX to synthetic local SOCKS/echo fixtures."""
import asyncio
import copy
import functools
import os
import socket
import struct
import tempfile
import unittest
from unittest.mock import AsyncMock

from tapik_bridge import gre
from tapik_bridge.client import BridgeClient
from tapik_bridge.protocol import BridgeError, encode_address, fingerprint
from tapik_bridge.server import BridgeServer, generate_cert, build_ssl_context


class NamedEgressSessions(unittest.IsolatedAsyncioTestCase):
    def tls_fixture(self):
        # Normal runner uses temporary files. In a Linux read-only lab, anonymous
        # in-memory file descriptors exercise the same certificate code.
        try:
            temp = tempfile.TemporaryDirectory()
        except OSError:
            if not hasattr(os, "memfd_create"):
                raise
            cert_fd, key_fd = os.memfd_create("egress-cert"), os.memfd_create("egress-key")
            self.addCleanup(os.close, cert_fd)
            self.addCleanup(os.close, key_fd)
            cert, key = f"/proc/self/fd/{cert_fd}", f"/proc/self/fd/{key_fd}"
        else:
            self.addCleanup(temp.cleanup)
            cert, key = os.path.join(temp.name, "cert.pem"), os.path.join(temp.name, "key.pem")
        generate_cert(cert, key)
        return build_ssl_context(cert, key)

    async def asyncSetUp(self):
        self.clients, self.listeners = [], []
        self.proxy_seen, self.target_seen = [], []
        self.target = await asyncio.start_server(self.echo, "127.0.0.1", 0)
        self.listeners.append(self.target)
        self.target_port = self.target.sockets[0].getsockname()[1]
        self.proxies = {}
        for name in ("office", "local-tor"):
            listener = await asyncio.start_server(functools.partial(self.socks, name), "127.0.0.1", 0)
            self.listeners.append(listener)
            self.proxies[name] = listener.sockets[0].getsockname()[1]
        self.cfg = {
            "allow_private": True,  # synthetic loopback only
            "upstream_fallback": "block",
            "upstreams": [
                {"name": "office", "type": "socks5", "udp": False,
                 "server": "127.0.0.1", "port": self.proxies["office"]},
                {"name": "local-tor", "type": "tor", "start": False,
                 "server": "127.0.0.1", "port": self.proxies["local-tor"]},
            ],
            "users": [
                {"name": "alice", "password": "fixture-password", "smart_dns_client_choice": True},
                {"name": "legacy", "password": "fixture-password", "smart_dns_client_choice": True},
                {"name": "direct", "password": "fixture-password"},
            ],
            "egress_policy": {"enabled": True,
                              "approved_routes": ["office", "local-tor", "direct"],
                              "users": {
                                  "alice": {"allowed": ["office", "local-tor"], "default": "office"},
                                  "direct": {"allowed": ["direct"], "default": "direct"},
                              }},
        }
        self.bridge = BridgeServer("unused.json")
        await self.configure(self.cfg)
        ctx, self.fp = self.tls_fixture()
        listener = await asyncio.start_server(
            functools.partial(self.bridge._handle, 443), "127.0.0.1", 0, ssl=ctx)
        self.listeners.append(listener)
        self.port = listener.sockets[0].getsockname()[1]

    async def configure(self, cfg):
        self.bridge.apply_config(cfg)
        await self.bridge.router.configure(cfg)

    async def asyncTearDown(self):
        for client in self.clients:
            await client.stop_async()
        for user in self.bridge.users.values():
            user.close_all()
        for listener in self.listeners:
            listener.close()
            await listener.wait_closed()
        await self.bridge.router.close()
        await asyncio.sleep(0.03)

    def client(self, route=None, user="alice", device="a", password="fixture-password", **kwargs):
        client = BridgeClient("127.0.0.1", self.port, user, password,
                              egress_route=route, device_id=device,
                              connect_timeout=1, log=lambda _: None, **kwargs)
        # Real TLS/auth/WS, fixture pin comes from generated certificate; do not
        # read/write the normal user's pin store in these tests.
        client._check_fingerprint = lambda der: self.assertEqual(fingerprint(der), self.fp)
        self.clients.append(client)
        return client

    async def echo(self, reader, writer):
        try:
            data = await reader.read(4096)
            if data:
                self.target_seen.append(data)
                writer.write(data)
                await writer.drain()
            await reader.read()
        finally:
            writer.close()
            await writer.wait_closed()

    async def socks(self, name, reader, writer):
        other = None
        try:
            if await reader.readexactly(3) != b"\x05\x01\x00":
                return
            writer.write(b"\x05\x00")
            await writer.drain()
            packet = await reader.readexactly(10)
            if packet != (b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1")
                          + struct.pack("!H", self.target_port)):
                return  # no other network target can be reached by this fixture
            self.proxy_seen.append(name)
            peer, other = await asyncio.open_connection("127.0.0.1", self.target_port)
            writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            await writer.drain()
            data = await reader.read(4096)
            other.write(data)
            await other.drain()
            writer.write(await peer.readexactly(len(data)))
            await writer.drain()
            await reader.read()
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            if other:
                other.close()
                await other.wait_closed()
            writer.close()
            await writer.wait_closed()

    async def roundtrip(self, client, data=b"hello"):
        stream = await client._open_stream(host="127.0.0.1", port=self.target_port)
        try:
            await stream.write(data)
            self.assertEqual(await asyncio.wait_for(stream.read(), 2), data)
        finally:
            stream.close()

    async def test_real_selected_sessions_and_legacy_are_isolated(self):
        first = self.client("office", device="first")
        second = self.client("local-tor", device="second")
        legacy = self.client(user="legacy", device="legacy")
        direct = self.client("direct", user="direct", device="direct")
        self.assertEqual((await first.ping())["egress"]["route"], "office")
        self.assertEqual((await second.ping())["egress"]["route"], "local-tor")
        self.assertNotIn("egress", await legacy.ping())
        await self.roundtrip(first, b"office")
        await self.roundtrip(second, b"tor")
        await self.roundtrip(legacy, b"legacy")
        await self.roundtrip(direct, b"direct")
        self.assertEqual(self.proxy_seen, ["office", "local-tor"])
        self.assertEqual(self.target_seen, [b"office", b"tor", b"legacy", b"direct"])
        self.assertEqual(self.bridge.users["alice"].used, 2 * (len(b"office") + len(b"tor")))
        sessions = {x.device: x.egress_route for x in self.bridge.users["alice"].sessions}
        self.assertEqual(sessions, {"first": "office", "second": "local-tor"})

    async def test_local_socks_entrypoint_numeric_only(self):
        selected = self.client("office", listen_port=0)
        await selected.ping()
        port = await selected.start_async()
        async def connect_target(host):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            self.assertEqual(await reader.readexactly(2), b"\x05\x00")
            writer.write(b"\x05\x01\x00" + encode_address(host, self.target_port))
            await writer.drain()
            return reader, writer
        reader, writer = await connect_target("127.0.0.1")
        try:
            self.assertEqual((await reader.readexactly(10))[1], 0)
            writer.write(b"local-entrypoint")
            await writer.drain()
            self.assertEqual(await asyncio.wait_for(reader.readexactly(16), 2), b"local-entrypoint")
        finally:
            writer.close()
            await writer.wait_closed()
        reader, writer = await connect_target("example.org")
        try:
            self.assertNotEqual((await reader.readexactly(10))[1], 0)
        finally:
            writer.close()
            await writer.wait_closed()
        self.assertEqual(self.proxy_seen, ["office"])

    async def test_smart_dns_sessions_remain_separate(self):
        cfg = copy.deepcopy(self.cfg)
        cfg["smart_dns"] = {"domains": ["example.org"], "servers": ["8.8.8.8"]}
        await self.configure(cfg)
        self.bridge.smart_dns.resolve = AsyncMock(return_value=["192.0.2.35"])
        dns_client = self.client(user="legacy", device="dns", smart_dns_mode="on")
        await dns_client._get_session()
        selected = self.client("local-tor", device="egress")
        await self.roundtrip(selected)
        dns_session = next(s for s in self.bridge.users["legacy"].sessions if s.device == "dns")
        self.assertEqual(await self.bridge._lookup("example.org", 443, session=dns_session),
                         ["192.0.2.35"])
        self.assertEqual(dns_session.smart_dns_mode, "on")
        self.assertIsNone(dns_session.egress_route)
        self.bridge.smart_dns.resolve.assert_awaited_once_with("example.org")
        self.assertEqual(self.proxy_seen, ["local-tor"])

    async def test_denied_accounts_routes_auth_and_quota(self):
        for route, user, password in (
            ("office", "legacy", "fixture-password"),
            ("direct", "alice", "fixture-password"),
            ("unknown", "alice", "fixture-password"),
            ("office", "alice", "wrong-password"),
        ):
            with self.subTest(route=route, user=user), self.assertRaises(BridgeError):
                await self.client(route, user, password=password)._get_session()
        alice = self.bridge.users["alice"]
        alice.quota = 1
        alice.used = 1
        with self.assertRaises(BridgeError):
            await self.client("office")._get_session()
        self.assertEqual(self.proxy_seen, [])

    async def test_server_rejects_unsupported_raw_mux_streams_and_private(self):
        selected = self.client("office")
        mux = await selected._get_session()
        for host, port in (("example.org", 443), ("127.0.0.1", 53),
                           ("127.0.0.1", 853), (gre.HOST, self.target_port)):
            with self.subTest(host=host, port=port), self.assertRaises(BridgeError):
                await mux.open_stream(False, encode_address(host, port), 2)
        with self.assertRaises(BridgeError):
            await mux.open_stream(True, b"", 2)
        self.bridge.config["allow_private"] = False
        with self.assertRaises(BridgeError):
            await mux.open_stream(False, encode_address("127.0.0.1", self.target_port), 2)
        self.assertEqual(self.proxy_seen, [])

    async def test_rules_block_and_conflict_fail_closed(self):
        for rule in ({"ip_cidr": ["127.0.0.0/8"], "upstream": "block"},
                     {"ip_cidr": ["127.0.0.0/8"], "upstream": "local-tor"},
                     {"domains": ["example.org"], "upstream": "block"}):
            cfg = copy.deepcopy(self.cfg)
            cfg["route_rules"] = [rule]
            await self.configure(cfg)
            with self.subTest(rule=rule), self.assertRaises(BridgeError):
                await self.roundtrip(self.client("office"))
        self.assertEqual(self.proxy_seen, [])
        cfg = copy.deepcopy(self.cfg)
        cfg["route_rules"] = [{"ip_cidr": ["127.0.0.0/8"], "upstream": "office"}]
        await self.configure(cfg)
        await self.roundtrip(self.client("office"))
        self.assertEqual(self.proxy_seen, ["office"])

    async def test_reload_revokes_session_without_fallback(self):
        selected = self.client("office")
        await self.roundtrip(selected)
        mux = selected._mux
        cfg = copy.deepcopy(self.cfg)
        cfg["egress_policy"]["users"]["alice"] = {"allowed": ["local-tor"], "default": "local-tor"}
        await self.configure(cfg)
        await asyncio.wait_for(mux.closed_event.wait(), 2)
        with self.assertRaises(BridgeError):
            await selected._open_stream(host="127.0.0.1", port=self.target_port)
        self.assertEqual(self.proxy_seen, ["office"])

    async def test_old_server_ack_missing_fails_both_ping_and_mux(self):
        self.bridge._egress_negotiation = lambda *args: (None, None)
        explicit = self.client("office")
        with self.assertRaises(BridgeError):
            await explicit.ping()
        with self.assertRaises(BridgeError):
            await explicit._get_session()
        self.assertIsNone(explicit._mux)
        self.assertTrue(explicit.use_mux)
        with self.assertRaises(BridgeError):
            await explicit.start_async()
        self.assertIsNone(explicit._socks_server)
        explicit._get_session = AsyncMock(return_value=None)
        explicit._open_bridge = AsyncMock()
        with self.assertRaises(BridgeError):
            await explicit._open_stream(host="127.0.0.1", port=self.target_port)
        explicit._open_bridge.assert_not_awaited()
        self.assertEqual(self.proxy_seen, [])

    async def test_no_tls_and_conflicting_smart_dns_rejected_server_side(self):
        raw = self.client()
        self.bridge._dns_negotiation = lambda *args: (None, {"mode": "inherit"})
        raw._hello = lambda: b'{"egress_route":"office","smart_dns_mode":"off"}'
        with self.assertRaises(BridgeError):
            await raw._get_session()
        listener = await asyncio.start_server(
            functools.partial(self.bridge._handle, 443), "127.0.0.1", 0)
        self.listeners.append(listener)
        plain = BridgeClient("127.0.0.1", listener.sockets[0].getsockname()[1],
                             "alice", "fixture-password", use_tls=False, connect_timeout=1)
        self.clients.append(plain)
        plain._hello = lambda: b'{"egress_route":"office"}'
        with self.assertRaises(BridgeError):
            await plain._get_session()
        self.assertEqual(self.proxy_seen, [])

    def test_explicit_client_validation_and_conflicting_ack(self):
        for kwargs in ({"use_tls": False}, {"use_mux": False}, {"smart_dns_mode": "off"},
                       {"smart_dns_mode": "on"}, {"listen_host": "0.0.0.0"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.client("office", **kwargs)
        explicit = self.client("office")
        for ack in ({}, {"egress": {"version": True, "accepted": True, "route": "office",
                                   "transport": "tcp-ip-only"}},
                    {"egress": {"version": 1, "accepted": True, "route": "local-tor",
                                "transport": "tcp-ip-only"}}):
            with self.subTest(ack=ack), self.assertRaises(BridgeError):
                explicit._validate_egress_choice(ack)
        with self.assertRaises(AttributeError):
            explicit.egress_route = "local-tor"


class CatalogAccessTests(unittest.IsolatedAsyncioTestCase):
    # Same real pinned TLS native client/server fixture; do not repeat unrelated tests.
    tls_fixture = NamedEgressSessions.tls_fixture
    asyncSetUp = NamedEgressSessions.asyncSetUp
    configure = NamedEgressSessions.configure
    asyncTearDown = NamedEgressSessions.asyncTearDown
    client = NamedEgressSessions.client
    echo = NamedEgressSessions.echo
    socks = NamedEgressSessions.socks
    roundtrip = NamedEgressSessions.roundtrip

    async def test_account_scope_allowance_and_redaction(self):
        cfg = copy.deepcopy(self.cfg)
        cfg["users"][0].update(quota_gb=1, expires="2099-06-01")
        cfg["upstreams"][0]["provider"] = "openvpn-sidecar"
        cfg["smart_dns"] = {"domains": ["example.org"], "servers": ["8.8.8.8"], "default_mode":"off", "provider":"shecan"}
        await self.configure(cfg)
        self.bridge.users["alice"].used = 123
        account = await self.client().ping()
        cat = account["route_catalog"]
        self.assertTrue(cat["smart_dns_choice"])
        self.assertEqual(account["smart_dns"]["provider"], "shecan")
        self.assertEqual(account["remaining_bytes"], 1024**3 - 123)
        self.assertGreater(account["days_remaining"], 0)
        own = {i["id"]: i for i in cat["routes"]}
        self.assertEqual(set(own), {"local-tor", "office"})
        self.assertEqual(own["office"]["provider"], "openvpn-sidecar")
        for field in ("127.0.0.1", "fixture-password", "8.8.8.8", "2099", "legacy"):
            self.assertNotIn(field, repr(cat))
        self.assertEqual((own["office"]["available"], own["office"]["health"]), (True, "unknown"))
        legacy = await self.client(user="legacy").ping()
        self.assertEqual(legacy["route_catalog"]["routes"], [])
        self.assertIsNone(legacy["remaining_bytes"])
        self.assertIsNone(legacy["days_remaining"])

    async def test_named_only_discovers_without_tunnel_but_cannot_open_legacy(self):
        from tapik_bridge.protocol import CMD_CONNECT, CMD_UDP, ST_FORBIDDEN
        cfg = copy.deepcopy(self.cfg)
        cfg["users"][0]["require_named_egress"] = True
        await self.configure(cfg)
        c = self.client()
        self.assertFalse((await c.ping())["route_catalog"]["bridge_default_allowed"])
        self.assertEqual(len(self.bridge.users["alice"].sessions), 0)
        for op in (lambda: c._get_session(), lambda: c._open_bridge(CMD_CONNECT, "127.0.0.1", self.target_port),
                   lambda: c._open_bridge(CMD_UDP)):
            with self.assertRaises(BridgeError) as err:
                await op()
            self.assertEqual(err.exception.status, ST_FORBIDDEN)
        self.assertIsNone(self.bridge.proxy_session(self.bridge.users["alice"], "127.0.0.1", 443, "socks")[0])
        await self.roundtrip(self.client("office"), b"allowed")
        self.assertEqual(self.proxy_seen, ["office"])

    async def test_revocation_no_other_users_routes(self):
        c = self.client("office")
        await self.roundtrip(c)
        cfg = copy.deepcopy(self.cfg)
        cfg["egress_policy"]["users"]["alice"] = {"allowed": ["local-tor"], "default":"local-tor"}
        cfg["users"][0]["require_named_egress"] = True
        await self.configure(cfg)
        with self.assertRaises(BridgeError):
            await c.ping()
        self.assertEqual([r["id"] for r in (await self.client().ping())["route_catalog"]["routes"]], ["local-tor"])
        for request in [self.client("unknown"), self.client("office", user="legacy")]:
            with self.assertRaises(BridgeError):
                await request.ping()
        self.assertEqual(self.proxy_seen, ["office"])

    async def test_blocked_expired_overquota_no_catalog(self):
        cfg = copy.deepcopy(self.cfg)
        cfg["users"][0]["blocked_devices"] = ["no"]
        await self.configure(cfg)
        for scenario in ("blocked", "expired", "quota"):
            if scenario == "expired":
                cfg["users"][0].update(blocked_devices=[], expires="2000-01-01")
                await self.configure(cfg)
            if scenario == "quota":
                cfg["users"][0].update(expires="", quota_gb=1)
                await self.configure(cfg)
                self.bridge.users["alice"].used = 1024**3
            c = self.client(device="no")
            with self.assertRaises(BridgeError):
                await c.ping()
            self.assertNotIn("route_catalog", c.account_info)

    async def test_managed_helpers_must_be_stopped_before_strict_activation(self):
        from unittest.mock import Mock, patch
        cfg = copy.deepcopy(self.cfg)
        cfg["users"][0]["require_named_egress"] = True
        helpers = self.bridge.vpnservers
        for attr in ("openvpn", "accel"):
            setattr(helpers, attr, object())
            with self.assertRaisesRegex(ValueError, "Stop classic"):
                self.bridge.apply_config(cfg)
            setattr(helpers, attr, None)
        helpers._ipsec_binary = "fixture-no-command-executed"
        with patch("tapik_bridge.vpnserver._run", return_value=Mock(returncode=1)):
            await helpers._stop_ipsec()
        self.assertTrue(helpers.may_have_active_classic_tunnel())
        with self.assertRaisesRegex(ValueError, "Stop classic"):
            self.bridge.apply_config(cfg)
        with patch("tapik_bridge.vpnserver._run", return_value=Mock(returncode=0)):
            await helpers._stop_ipsec()
        await self.configure(cfg)
        self.assertNotIn("alice", helpers._users())

    async def test_transport_credentials_only_for_eligible_tls_accounts(self):
        from unittest.mock import Mock
        factory = Mock(return_value={"wireguard":{"private_key":"sentinel-only"}})
        self.bridge.inbounds.transports = factory
        # Valid TLS account with permission to use legacy transports.
        self.assertEqual((await self.client(user="legacy").ping())["transports"]["wireguard"]["private_key"], "sentinel-only")
        factory.reset_mock()
        cfg = copy.deepcopy(self.cfg)
        cfg["users"][0]["require_named_egress"] = True
        await self.configure(cfg)
        c = self.client("office")
        self.assertNotIn("transports", await c.ping())
        await self.roundtrip(c)
        self.assertNotIn("sentinel-only", repr(c.account_info))
        cfg["users"][0]["expires"] = "2000-01-01"
        await self.configure(cfg)
        denied = self.client()
        with self.assertRaises(BridgeError):
            await denied.ping()
        self.assertEqual(denied.account_info, {})
        # The transport class is derived from the accepted socket, not the hello.
        plain = self.bridge._session_info(self.bridge.users["legacy"], None, False, {}, None)
        self.assertFalse({"transports", "route_catalog", "user", "used_bytes", "expires"} & plain.keys())
        factory.assert_not_called()

    async def test_unavailable_does_not_disclose_internal_state_or_fall_back(self):
        self.bridge.router.get("office").error = "fixture-sensitive-error"
        c = await self.client().ping()
        self.assertNotIn("fixture-sensitive-error", repr(c["route_catalog"]))
        row = next(r for r in c["route_catalog"]["routes"] if r["id"] == "office")
        self.assertEqual((row["available"], row["health"]), (False, "unavailable"))
        with self.assertRaises(BridgeError):
            await self.roundtrip(self.client("office"))
        self.assertEqual(self.target_seen, [])


if __name__ == "__main__":
    unittest.main()
