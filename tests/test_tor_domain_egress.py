"""Synthetic Tor SOCKS5 RESOLVE fixtures and actual local Tapik TLS/MUX.

No real Tor, external DNS, or external destination. The mock maps exactly the
tested public-address CONNECT packet to a separately started loopback echo.
"""
import asyncio
import copy
import functools
import ipaddress
import os
import ssl
import struct
import tempfile
import unittest
from unittest.mock import AsyncMock

from tapik_bridge.client import BridgeClient
from tapik_bridge.egress_policy import EgressDenied
from tapik_bridge.egress_registry import BoundEgressRegistry, LocalEndpoint
from tapik_bridge.protocol import BridgeError, encode_address, fingerprint
from tapik_bridge.server import BridgeServer, build_ssl_context, generate_cert
from tapik_bridge.tor_resolve import canonical_tor_hostname, public_tor_address, resolve_local_tor

PUBLIC = ipaddress.ip_address("93.184.216.34")
PUBLIC6 = ipaddress.ip_address("2606:4700:4700::1111")
TEST_HOST = "example.org"
PAYLOAD = b"\x16\x03\x03\x00\x0bexample.org"  # synthetic opaque TLS-like bytes


def config(port, domains=True):
    return {
        "allow_private": True,  # domain resolution must reject private IP anyway
        "upstream_fallback": "block",
        "upstreams": [{"name": "local-tor", "type": "tor", "start": False,
                       "server": "127.0.0.1", "port": port}],
        "users": [{"name": "alice", "password": "fixture-password"},
                  {"name": "legacy", "password": "fixture-password"}],
        "egress_policy": {
            "enabled": True, "approved_routes": ["local-tor", "direct"],
            "tor_domain_routes": ["local-tor"] if domains else [],
            "users": {"alice": {"allowed": ["local-tor"], "default": "local-tor"}},
        },
    }


class NameAndConfigTests(unittest.TestCase):
    def test_explicit_separate_tor_approval(self):
        cfg = config(19050)
        self.assertTrue(BoundEgressRegistry.from_bridge_config(cfg).domain_capable("local-tor"))
        cfg["egress_policy"].pop("tor_domain_routes")
        self.assertFalse(BoundEgressRegistry.from_bridge_config(cfg).domain_capable("local-tor"))
        for entry in (["direct"], ["missing"], ["local-tor", "local-tor"], "local-tor", None):
            cfg["egress_policy"]["tor_domain_routes"] = entry
            with self.subTest(entry=entry), self.assertRaises(EgressDenied):
                BoundEgressRegistry.from_bridge_config(cfg)
        cfg = config(19050)
        cfg["upstreams"] = [{"name": "local-tor", "type": "socks5", "udp": False,
                             "server": "127.0.0.1", "port": 19050}]
        with self.assertRaises(EgressDenied):
            BoundEgressRegistry.from_bridge_config(cfg)

    def test_canonical_names_and_special_addresses_denied(self):
        self.assertEqual(canonical_tor_hostname("EXAMPLE.ORG."), TEST_HOST)
        for value in ("localhost", "foo.local", "foo.onion", "foo.exit", "foo.home.arpa",
                      "x.internal", "foo.test", "foo.example", "192.168.1.1", "a..org",
                      "-abc.org", "a_.org", "a.org..", "abc.xn--test", "é.org", "a.org:443",
                      "a.org\x00", "a." + "b" * 64, None):
            with self.subTest(value=value), self.assertRaises(EgressDenied):
                canonical_tor_hostname(value)

    def test_public_unicast_only(self):
        for good in (PUBLIC, PUBLIC6):
            self.assertEqual(public_tor_address(good), good)
        for value in ("0.0.0.0", "127.0.0.1", "10.0.0.1", "100.64.0.1",
                      "169.254.169.254", "192.168.1.1", "192.0.0.9", "224.0.0.1",
                      "255.255.255.255", "::", "::1", "::ffff:8.8.8.8",
                      "64:ff9b::a00:1", "2002:a00:1::1", "fc00::1", "fe80::1",
                      "2001:db8::1", "3fff::1", "ff00::1"):
            with self.subTest(value=value), self.assertRaises(EgressDenied):
                public_tor_address(ipaddress.ip_address(value))


class ResolveTests(unittest.IsolatedAsyncioTestCase):
    async def exchange(self, reply, method=b"\x05\x00", endpoint_kind="tor"):
        seen = []
        done = asyncio.Event()
        async def handler(reader, writer):
            try:
                seen.append(await reader.readexactly(3))
                writer.write(method)
                await writer.drain()
                if method == b"\x05\x00":
                    seen.append(await reader.readexactly(7 + len(TEST_HOST)))
                    writer.write(reply)
                    await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()
                done.set()
        listener = await asyncio.start_server(handler, "127.0.0.1", 0)
        async with listener:
            endpoint = LocalEndpoint(endpoint_kind, "127.0.0.1", listener.sockets[0].getsockname()[1])
            result = await resolve_local_tor(endpoint, TEST_HOST)
            await asyncio.wait_for(done.wait(), 2)
        self.assertEqual(seen, [b"\x05\x01\x00",
                                b"\x05\xf0\x00\x03" + bytes([len(TEST_HOST)]) + TEST_HOST.encode() + b"\x00\x00"])
        return result

    async def test_verified_ipv4_and_ipv6_resolve_frames(self):
        for addr in (PUBLIC, PUBLIC6):
            atyp = b"\x01" if addr.version == 4 else b"\x04"
            reply = b"\x05\x00\x00" + atyp + addr.packed + b"\x00\x00"
            self.assertEqual(await self.exchange(reply), addr)

    async def test_failed_or_ambiguous_resolution(self):
        for reply in (b"", b"\x04\x00\x00\x01", b"\x05\x00\x01\x01",
                      b"\x05\x04\x00\x01", b"\x05\x00\x00\x03\x01x\x00\x00",
                      b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00",
                      b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"):
            with self.subTest(reply=reply), self.assertRaises(EgressDenied):
                await self.exchange(reply)
        with self.assertRaises(EgressDenied):
            await self.exchange(b"", method=b"\x05\x02")
        with self.assertRaises(EgressDenied):
            await resolve_local_tor(LocalEndpoint("socks5", "127.0.0.1", 19050), TEST_HOST)
        with self.assertRaises(EgressDenied):
            await resolve_local_tor(LocalEndpoint("tor", "192.0.2.1", 19050), TEST_HOST)


class TorDomainSessions(unittest.IsolatedAsyncioTestCase):
    def tls_fixture(self, common_name="localhost"):
        try:
            tmp = tempfile.TemporaryDirectory()
        except OSError:
            if not hasattr(os, "memfd_create"):
                raise
            fds = [os.memfd_create("tor-domain-cert"), os.memfd_create("tor-domain-key")]
            for fd in fds:
                self.addCleanup(os.close, fd)
            cert, key = [f"/proc/self/fd/{fd}" for fd in fds]
        else:
            self.addCleanup(tmp.cleanup)
            cert, key = os.path.join(tmp.name, "cert.pem"), os.path.join(tmp.name, "key.pem")
        generate_cert(cert, key, common_name=common_name)
        ctx, fp = build_ssl_context(cert, key)
        with open(cert, encoding="ascii") as f:
            pem = f.read()
        return ctx, fp, pem

    async def asyncSetUp(self):
        self.clients, self.listeners = [], []
        self.seen, self.echo_seen = [], []
        self.answer = PUBLIC
        self.resolve_failure = False
        self.relay_arbitrary_fixture = False
        self.resolve_started = asyncio.Event()
        self.resolve_release = asyncio.Event()
        self.resolve_release.set()
        self.target = await asyncio.start_server(self.echo, "127.0.0.1", 0)
        self.listeners.append(self.target)
        self.target_port = self.target.sockets[0].getsockname()[1]
        self.proxy = await asyncio.start_server(self.mock_tor, "127.0.0.1", 0)
        self.listeners.append(self.proxy)
        self.cfg = config(self.proxy.sockets[0].getsockname()[1])
        self.bridge = BridgeServer("unused.json")
        self.bridge._lookup = AsyncMock(side_effect=AssertionError("system/ordinary DNS forbidden"))
        await self.configure(self.cfg)
        ctx, self.fp, _ = self.tls_fixture()
        listener = await asyncio.start_server(
            functools.partial(self.bridge._handle, 443), "127.0.0.1", 0, ssl=ctx)
        self.listeners.append(listener)
        self.port = listener.sockets[0].getsockname()[1]

    async def configure(self, cfg):
        self.bridge.apply_config(cfg)
        await self.bridge.router.configure(cfg)

    async def asyncTearDown(self):
        self.resolve_release.set()
        for client in self.clients:
            await client.stop_async()
        for user in self.bridge.users.values():
            user.close_all()
        for listener in self.listeners:
            listener.close()
            await listener.wait_closed()
        await self.bridge.router.close()
        await asyncio.sleep(0.03)
        self.bridge._lookup.assert_not_awaited()

    def client(self, route="local-tor", user="alice", device="a"):
        client = BridgeClient("127.0.0.1", self.port, user, "fixture-password",
                              device_id=device, egress_route=route, listen_port=0,
                              connect_timeout=1, log=lambda _: None)
        client._check_fingerprint = lambda der: self.assertEqual(fingerprint(der), self.fp)
        self.clients.append(client)
        return client

    async def echo(self, reader, writer):
        try:
            data = await reader.readexactly(len(PAYLOAD))
            self.echo_seen.append(data)
            writer.write(data)
            await writer.drain()
            await reader.read()
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            await writer.wait_closed()

    async def mock_tor(self, reader, writer):
        peer = None
        try:
            if await reader.readexactly(3) != b"\x05\x01\x00":
                return
            writer.write(b"\x05\x00")
            await writer.drain()
            version, cmd, reserved, atyp = await reader.readexactly(4)
            if version != 5 or reserved != 0:
                return
            if cmd == 0xF0 and atyp == 3:
                n = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(n)).decode("ascii")
                port = struct.unpack("!H", await reader.readexactly(2))[0]
                self.seen.append(("resolve", host, port))
                self.resolve_started.set()
                await self.resolve_release.wait()
                if self.resolve_failure:
                    writer.write(b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00")
                else:
                    atyp = b"\x01" if self.answer.version == 4 else b"\x04"
                    writer.write(b"\x05\x00\x00" + atyp + self.answer.packed + b"\x00\x00")
                await writer.drain()
                return
            if cmd != 1 or atyp not in (1, 4):
                return
            address = ipaddress.ip_address(await reader.readexactly(4 if atyp == 1 else 16))
            port = struct.unpack("!H", await reader.readexactly(2))[0]
            self.seen.append(("connect", str(address), port))
            # The mock will NOT open that public address. Only its exact
            # synthetic approved test target maps to a loopback echo socket.
            if address != self.answer or port not in (80, 443):
                return
            r, peer = await asyncio.open_connection("127.0.0.1", self.target_port)
            writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            await writer.drain()
            if self.relay_arbitrary_fixture:
                async def pipe(source, dest):
                    while True:
                        data = await source.read(8192)
                        if not data:
                            return
                        dest.write(data)
                        await dest.drain()
                tasks = [asyncio.create_task(pipe(reader, peer)), asyncio.create_task(pipe(r, writer))]
                try:
                    await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                finally:
                    for task in tasks:
                        task.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
            else:
                peer.write(await reader.readexactly(len(PAYLOAD)))
                await peer.drain()
                writer.write(await r.readexactly(len(PAYLOAD)))
                await writer.drain()
                await reader.read()
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            if peer:
                peer.close()
                await peer.wait_closed()
            writer.close()
            await writer.wait_closed()

    async def roundtrip(self, client, host=TEST_HOST, port=443):
        stream = await client._open_stream(host=host, port=port)
        try:
            await stream.write(PAYLOAD)
            self.assertEqual(await asyncio.wait_for(stream.read(), 2), PAYLOAD)
        finally:
            stream.close()

    async def test_named_socks_entire_native_route_and_tls_bytes_unchanged(self):
        route = self.client()
        self.assertEqual((await route.ping())["egress"]["transport"], "tcp-ip-tor-domain")
        port = await route.start_async()
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            self.assertEqual(await reader.readexactly(2), b"\x05\x00")
            writer.write(b"\x05\x01\x00" + encode_address("EXAMPLE.ORG.", 443))
            await writer.drain()
            self.assertEqual((await reader.readexactly(10))[1], 0)
            writer.write(PAYLOAD)
            await writer.drain()
            self.assertEqual(await asyncio.wait_for(reader.readexactly(len(PAYLOAD)), 2), PAYLOAD)
        finally:
            writer.close()
            await writer.wait_closed()
        self.assertEqual(self.seen, [("resolve", TEST_HOST, 0), ("connect", str(PUBLIC), 443)])
        self.assertEqual(self.echo_seen, [PAYLOAD])

    async def test_real_inner_tls_hostname_and_certificate_verification(self):
        ctx, fp, pem = self.tls_fixture(TEST_HOST)
        names = []
        ctx.set_servername_callback(lambda _ssl, name, _ctx: names.append(name))
        listener = await asyncio.start_server(self.echo, "127.0.0.1", 0, ssl=ctx)
        self.listeners.append(listener)
        self.target_port = listener.sockets[0].getsockname()[1]
        self.relay_arbitrary_fixture = True

        route = self.client()
        stream = await route._open_stream(host=TEST_HOST, port=443)
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        app = ssl.create_default_context(cadata=pem).wrap_bio(
            incoming, outgoing, server_hostname=TEST_HOST)
        async def flush():
            while outgoing.pending:
                await stream.write(outgoing.read())
        async def feed():
            await flush()
            data = await asyncio.wait_for(stream.read(), 2)
            self.assertTrue(data)
            incoming.write(data)
        try:
            while True:
                try:
                    app.do_handshake()
                    await flush()
                    break
                except ssl.SSLWantReadError:
                    await feed()
            self.assertEqual(fingerprint(app.getpeercert(binary_form=True)), fp)
            app.write(PAYLOAD)
            await flush()
            decrypted = b""
            while len(decrypted) < len(PAYLOAD):
                try:
                    decrypted += app.read(len(PAYLOAD) - len(decrypted))
                except ssl.SSLWantReadError:
                    await feed()
            self.assertEqual(decrypted, PAYLOAD)
            self.assertEqual(names, [TEST_HOST])
            self.assertEqual(self.seen, [("resolve", TEST_HOST, 0), ("connect", str(PUBLIC), 443)])
        finally:
            stream.close()

    async def test_ipv6_numeric_connect_through_same_runtime(self):
        self.answer = PUBLIC6
        await self.roundtrip(self.client())
        self.assertEqual(self.seen, [("resolve", TEST_HOST, 0), ("connect", str(PUBLIC6), 443)])

    async def test_old_or_disabled_capability_no_name_resolution(self):
        route = self.client()
        self.assertEqual((await route.ping())["egress"]["transport"], "tcp-ip-tor-domain")
        cfg = copy.deepcopy(self.cfg)
        cfg["egress_policy"]["tor_domain_routes"] = []
        await self.configure(cfg)
        with self.assertRaises(BridgeError):
            await self.roundtrip(route)
        mux = await route._get_session()
        with self.assertRaises(BridgeError):
            await mux.open_stream(False, encode_address(TEST_HOST, 443), 2)
        self.assertEqual(self.seen, [])

    async def test_domain_block_and_ambiguous_rule_no_resolve(self):
        for rule in ({"domains": ["example.org"], "upstream": "block"},
                     {"domains": ["other.org"], "upstream": "block"},
                     {"domains": ["example.org"], "upstream": "direct"}):
            cfg = copy.deepcopy(self.cfg)
            cfg["route_rules"] = [rule]
            await self.configure(cfg)
            with self.subTest(rule=rule), self.assertRaises(BridgeError):
                await self.roundtrip(self.client())
        self.assertEqual(self.seen, [])

    async def test_resolved_ip_block_conflict_and_matching_domain_route(self):
        for forced in ("block", "direct"):
            cfg = copy.deepcopy(self.cfg)
            cfg["route_rules"] = [{"domains": [TEST_HOST], "upstream": "local-tor"},
                                  {"ip_cidr": [str(PUBLIC) + "/32"], "upstream": forced}]
            await self.configure(cfg)
            with self.subTest(forced=forced), self.assertRaises(BridgeError):
                await self.roundtrip(self.client())
        self.assertEqual(self.seen, [("resolve", TEST_HOST, 0)] * 2)
        cfg = copy.deepcopy(self.cfg)
        cfg["route_rules"] = [{"domains": [TEST_HOST], "upstream": "local-tor"},
                              {"ip_cidr": [str(PUBLIC) + "/32"], "upstream": "local-tor"}]
        await self.configure(cfg)
        await self.roundtrip(self.client())
        self.assertEqual(self.seen[-2:], [("resolve", TEST_HOST, 0), ("connect", str(PUBLIC), 443)])

    async def test_private_or_failed_remote_answer_never_connects(self):
        self.answer = ipaddress.ip_address("127.0.0.1")
        with self.assertRaises(BridgeError):
            await self.roundtrip(self.client())
        self.answer = PUBLIC
        self.resolve_failure = True
        with self.assertRaises(BridgeError):
            await self.roundtrip(self.client())
        self.assertEqual(self.seen, [("resolve", TEST_HOST, 0)] * 2)
        self.assertEqual(self.echo_seen, [])

    async def test_unsupported_domain_transport_and_unapproved_account(self):
        with self.assertRaises(BridgeError):
            await self.client(user="legacy")._get_session()
        route = self.client()
        mux = await route._get_session()
        for host, port in (("a.onion", 443), ("foo.exit", 443), (TEST_HOST, 22),
                           (TEST_HOST, 53), (TEST_HOST, 853)):
            with self.subTest(host=host, port=port), self.assertRaises(BridgeError):
                await mux.open_stream(False, encode_address(host, port), 2)
        with self.assertRaises(BridgeError):
            await mux.open_stream(True, b"", 2)
        self.assertEqual(self.seen, [])

    async def test_revocation_during_remote_resolution_no_connect(self):
        self.resolve_release.clear()
        route = self.client()
        mux = await route._get_session()
        pending = asyncio.create_task(mux.open_stream(False, encode_address(TEST_HOST, 443), 2))
        try:
            await asyncio.wait_for(self.resolve_started.wait(), 2)
            cfg = copy.deepcopy(self.cfg)
            cfg["egress_policy"]["tor_domain_routes"] = []
            await self.configure(cfg)
            self.resolve_release.set()
            with self.assertRaises((ConnectionError, BridgeError)):
                await asyncio.wait_for(pending, 2)
            self.assertEqual(self.seen, [("resolve", TEST_HOST, 0)])
        finally:
            self.resolve_release.set()
            if not pending.done():
                pending.cancel()
                await asyncio.gather(pending, return_exceptions=True)


if __name__ == "__main__":
    unittest.main()
