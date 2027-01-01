import asyncio
import socket
import struct
import unittest
from unittest.mock import AsyncMock, Mock, patch
from tapik_bridge.smartdns import SmartDNS, _answer
from tapik_bridge.diagnose import wire
from tapik_bridge.server import BridgeServer


def policy():
    return SmartDNS.from_config({"smart_dns": {"domains": ["example.org"], "servers": ["8.8.8.8"]}})


def reply(query, addresses=(b"\x08\x08\x04\x04",), *, owner=b"\xc0\x0c", flags=0x8180):
    return (query[:2] + struct.pack("!5H", flags, 1, len(addresses), 0, 0) + query[12:] +
            b"".join(owner + struct.pack("!HHIH", 1, 1, 60, len(a)) + a for a in addresses))


class PolicyTests(unittest.TestCase):
    def test_scopes(self):
        cfg = policy()
        for name in ("Example.Org.", "foo.example.org"):
            self.assertTrue(cfg.matches(name))
        for name in ("notexample.org", "example.org.evil", "192.168.0.1"):
            self.assertFalse(cfg.matches(name))
        self.assertIsNone(SmartDNS.from_config({}))

    def test_transport_defaults_and_validation(self):
        self.assertEqual(policy().transport, "tcp")
        settings = {"domains": ["example.org"], "servers": ["8.8.8.8"], "transport": "udp"}
        self.assertEqual(SmartDNS.from_config({"smart_dns": settings}).transport, "udp")
        for transport in ("https", "", None):
            with self.assertRaises(ValueError):
                SmartDNS.from_config({"smart_dns": {**settings, "transport": transport}})

    def test_invalid(self):
        for domain in ("*", "*.example.org", "org", "a..b", "192.168.0.1", "https://example.org"):
            with self.subTest(domain=domain), self.assertRaises(ValueError):
                SmartDNS.from_config({"smart_dns": {"domains": [domain], "servers": ["8.8.8.8"]}})
        for addr in ("localhost", "127.0.0.1", "10.0.0.1", "::1", "100.64.0.1", "224.1.2.3", "::ffff:8.8.8.8"):
            with self.subTest(address=addr), self.assertRaises(ValueError):
                SmartDNS.from_config({"smart_dns": {"domains": ["example.org"], "servers": [addr]}})

    def test_answer(self):
        q = wire.build_dns_query("example.org", txid=42)
        self.assertEqual(_answer(reply(q), q, "example.org", 1), ["8.8.4.4"])
        with self.assertRaises(ValueError):
            _answer(reply(q, addresses=[b"\x7f\x00\x00\x01"]), q, "example.org", 1)
        with self.assertRaises(ValueError):
            _answer(reply(q, flags=0x8380), q, "example.org", 1)
        with self.assertRaises(ValueError):
            _answer(reply(q), q, "wrong.org", 1)
        with self.assertRaises(ValueError):
            _answer(reply(q)[:-1], q, "example.org", 1)
        self.assertEqual(_answer(reply(q, owner=wire.encode_dns_name("other.org")), q, "example.org", 1), [])

    def test_cname(self):
        q = wire.build_dns_query("example.org", txid=42)
        target = wire.encode_dns_name("alias.example.org")
        data = (q[:2] + struct.pack("!5H", 0x8180, 1, 2, 0, 0) + q[12:]
                + b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, len(target)) + target
                + target + struct.pack("!HHIH", 1, 1, 60, 4) + b"\x08\x08\x04\x04")
        self.assertEqual(_answer(data, q, "example.org", 1), ["8.8.4.4"])


class BridgeTests(unittest.IsolatedAsyncioTestCase):
    async def test_default_doh_legacy_and_initialized(self):
        old = BridgeServer.__new__(BridgeServer)
        old.config = {}
        old.doh = Mock()
        old.doh.resolve = AsyncMock(return_value=["9.9.9.9"])
        self.assertEqual(await old._lookup("example.org", 443), ["9.9.9.9"])
        old.doh.resolve.assert_awaited_once_with("example.org")
        fresh = BridgeServer("unused-test-config.json")
        self.assertIsNone(fresh.smart_dns)
        fresh.doh = old.doh
        self.assertEqual(await fresh._lookup("example.org", 443), ["9.9.9.9"])

    async def test_tcp_framing(self):
        q = wire.build_dns_query("example.org", txid=42)
        response = reply(q)
        reader = asyncio.StreamReader()
        reader.feed_data(struct.pack("!H", len(response)) + response)
        reader.feed_eof()
        writer = Mock()
        writer.drain = AsyncMock()
        with patch("tapik_bridge.smartdns.wire.build_dns_query", return_value=q), patch(
                "tapik_bridge.smartdns.asyncio.open_connection", new=AsyncMock(return_value=(reader, writer))) as opening:
            self.assertEqual(await policy()._query("8.8.8.8", "example.org", 1), ["8.8.4.4"])
            opening.assert_awaited_once_with("8.8.8.8", 53)
        writer.write.assert_called_once_with(struct.pack("!H", len(q)) + q)
        writer.close.assert_called_once()

    async def test_udp_noise_and_valid_response(self):
        loop = asyncio.get_running_loop()
        class Server(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport
            def datagram_received(self, query, addr):
                response = reply(query)
                self.transport.sendto(bytes([response[0] ^ 1]) + response[1:], addr)
                truncated = reply(query, addresses=(), flags=0x8380)
                self.transport.sendto(bytes([truncated[0] ^ 1]) + truncated[1:], addr)
                wrong = bytearray(response)
                wrong[13] = ord("z")
                self.transport.sendto(wrong, addr)
                rogue.sendto(response[:-4] + bytes([9] * 4), addr)
                self.transport.sendto(response, addr)
        rogue, _ = await loop.create_datagram_endpoint(asyncio.DatagramProtocol, local_addr=("127.0.0.1", 0))
        udp, _ = await loop.create_datagram_endpoint(Server, local_addr=("127.0.0.1", 0))
        try:
            resolver = SmartDNS(["example.org"], ["127.0.0.1"], "udp")  # loopback fixture bypasses config
            resolver._tcp = AsyncMock(side_effect=AssertionError("unexpected TCP"))
            with patch("tapik_bridge.smartdns.DNS_PORT", udp.get_extra_info("sockname")[1]):
                self.assertEqual(await asyncio.wait_for(resolver._query("127.0.0.1", "example.org", 1), 1),
                                 ["8.8.4.4"])
            resolver._tcp.assert_not_awaited()
        finally:
            udp.close()
            rogue.close()

    async def test_udp_valid_truncation_retries_tcp_same_server(self):
        received = []
        async def tcp_reply(reader, writer):
            try:
                size = int.from_bytes(await reader.readexactly(2), "big")
                query = await reader.readexactly(size)
                received.append(("tcp", query))
                response = reply(query)
                writer.write(struct.pack("!H", len(response)) + response)
                await writer.drain()
            finally:
                writer.close()
        tcp = await asyncio.start_server(tcp_reply, "127.0.0.1", 0)
        port = tcp.sockets[0].getsockname()[1]
        class Truncated(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport
            def datagram_received(self, query, addr):
                received.append(("udp", query))
                self.transport.sendto(reply(query, addresses=(), flags=0x8380), addr)
        udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(Truncated,
                                                                          local_addr=("127.0.0.1", port))
        try:
            resolver = SmartDNS(["example.org"], ["127.0.0.1"], "udp")
            with patch("tapik_bridge.smartdns.DNS_PORT", port):
                self.assertEqual(await asyncio.wait_for(resolver._query("127.0.0.1", "example.org", 1), 1),
                                 ["8.8.4.4"])
            self.assertEqual([name for name, _ in received], ["udp", "tcp"])
            self.assertEqual(received[0][1], received[1][1])
        finally:
            udp.close()
            tcp.close()
            await tcp.wait_closed()

    async def test_udp_no_response_no_tcp_or_default_fallback(self):
        udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            asyncio.DatagramProtocol, local_addr=("127.0.0.1", 0))
        try:
            resolver = SmartDNS(["example.org"], ["127.0.0.1"], "udp")
            resolver._tcp = AsyncMock(side_effect=AssertionError("unexpected TCP"))
            srv = BridgeServer("unused.json")
            srv.smart_dns = resolver
            srv.doh = Mock()
            srv.doh.resolve = AsyncMock()
            with patch("tapik_bridge.smartdns.DNS_PORT", udp.get_extra_info("sockname")[1]), patch(
                    "tapik_bridge.smartdns.DNS_TIMEOUT", 0.05):
                with self.assertRaises(OSError):
                    await BridgeServer._lookup(srv, "example.org", 443)
            resolver._tcp.assert_not_awaited()
            srv.doh.resolve.assert_not_awaited()
        finally:
            udp.close()

    async def test_routing_default_and_no_fallback(self):
        server = BridgeServer("unused.json")
        server.smart_dns = policy()
        server.smart_dns._query = AsyncMock(side_effect=OSError("provider unavailable"))
        server.doh = Mock()
        server.doh.resolve = AsyncMock(return_value=["9.9.9.9"])
        with self.assertRaises(OSError):
            await BridgeServer._lookup(server, "example.org", 443)
        server.doh.resolve.assert_not_awaited()
        self.assertEqual(await BridgeServer._lookup(server, "other.org", 443), ["9.9.9.9"])
        # A previously cached default UDP address is not reused after policy activation.
        self.assertIsNone(await BridgeServer._resolve_udp(server, "example.org", 443,
                            {("example.org", 443): ("9.9.9.9", 443)}))
        server.smart_dns._query = AsyncMock(side_effect=[["8.8.4.4"], []])
        self.assertEqual(await BridgeServer._lookup(server, "foo.example.org", 443), ["8.8.4.4"])

    def test_reload_fails_before_user_mutation(self):
        srv = Mock(spec=BridgeServer)
        with self.assertRaises(ValueError):
            BridgeServer.apply_config(srv, {"smart_dns": {"domains": [], "servers": []}}, initial=True)
        srv._load_usage.assert_not_called()


if __name__ == "__main__":
    unittest.main()
