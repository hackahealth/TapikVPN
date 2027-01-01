"""Direct Smart DNS policy, no OS configuration or public network access in tests."""
import asyncio
import struct
import unittest
from dataclasses import replace
from unittest.mock import AsyncMock, patch

from tapik_bridge.direct_smartdns import DirectAccessState, DirectSmartDNS, DirectSmartDnsDenied
from tapik_bridge.smartdns import SmartDNS


def config(**updates):
    return {"direct_smart_dns": {"enabled": True, "domains": ["example.org"],
                                 "servers": ["8.8.8.8"], "transport": "udp",
                                 "direct_provider_authorized": True,
                                 "source_ip_visible_acknowledged": True, **updates}}


def safe_state():
    return DirectAccessState(vpn_active=False, vpn_connecting=False, vpn_disconnecting=False,
                             kill_switch_active=False, leak_protection_active=False,
                             direct_egress_confirmed=True, device_egress_entitlement_confirmed=True)


class DirectPolicyTests(unittest.TestCase):
    def test_default_is_disabled_and_independent_of_bridge(self):
        self.assertFalse(DirectSmartDNS.from_config({}).enabled)
        self.assertFalse(DirectSmartDNS.from_config({"smart_dns": {"domains": ["example.org"],
                                                                  "servers": ["8.8.8.8"]}}).enabled)
        self.assertFalse(DirectSmartDNS.from_config({"direct_smart_dns": {"enabled": False}}).enabled)

    def test_explicit_authorization_and_valid_scope(self):
        self.assertTrue(DirectSmartDNS.from_config(config()).enabled)
        for updates in ({"direct_provider_authorized": False}, {"source_ip_visible_acknowledged": False},
                        {"enabled": 1}, {"servers": ["127.0.0.1"]}, {"domains": ["*"]},
                        {"transport": "https"}, {"token": "must not be consumed"}):
            with self.subTest(updates=updates), self.assertRaises(DirectSmartDnsDenied):
                DirectSmartDNS.from_config(config(**updates))


class DirectResolveTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.adapter = DirectSmartDNS.from_config(config())
        self.resolver = self.adapter._resolver
        self.resolver.resolve = AsyncMock(return_value=["8.8.4.4"])

    async def test_named_scope_and_original_tls_hostname(self):
        result = await self.adapter.resolve("WWW.Example.Org.", state=safe_state)
        self.assertEqual((result.server_name, result.port, result.addresses), ("www.example.org", 443, ("8.8.4.4",)))
        self.assertTrue(result.tls_required)
        self.assertTrue(result.source_ip_visible)
        self.resolver.resolve.assert_awaited_once_with("www.example.org")

    async def test_disallowed_input_never_resolves(self):
        for hostname, port in (("badexample.org", 443), ("example.org.evil", 443),
                               ("127.0.0.1", 443), ("https://example.org", 443), ("example.org", 80),
                               ("example.org", 53), ("example.org", 8443)):
            with self.subTest(host=hostname, port=port), self.assertRaises(DirectSmartDnsDenied):
                await self.adapter.resolve(hostname, port=port, state=safe_state)
        self.resolver.resolve.assert_not_awaited()
        with self.assertRaises(DirectSmartDnsDenied):
            await DirectSmartDNS.from_config({}).resolve("example.org", state=safe_state)

    async def test_unknown_or_active_network_state_never_resolves(self):
        for field in ("vpn_active", "vpn_connecting", "vpn_disconnecting", "kill_switch_active", "leak_protection_active"):
            for val in (True, None):
                with self.subTest(field=field, val=val), self.assertRaises(DirectSmartDnsDenied):
                    await self.adapter.resolve("example.org", state=lambda: replace(safe_state(), **{field: val}))
        for field in ("direct_egress_confirmed", "device_egress_entitlement_confirmed"):
            for val in (False, None, 1):
                with self.subTest(field=field, val=val), self.assertRaises(DirectSmartDnsDenied):
                    await self.adapter.resolve("example.org", state=lambda: replace(safe_state(), **{field: val}))
        with self.assertRaises(DirectSmartDnsDenied):
            await self.adapter.resolve("example.org", state=lambda: None)
        self.resolver.resolve.assert_not_awaited()

    async def test_state_is_rechecked_after_resolution(self):
        states = iter([safe_state(), replace(safe_state(), kill_switch_active=True)])
        with self.assertRaises(DirectSmartDnsDenied):
            await self.adapter.resolve("example.org", state=lambda: next(states))
        self.resolver.resolve.assert_awaited_once()

    async def test_provider_failure_or_private_answer_never_falls_back(self):
        for result in ([], ["127.0.0.1"], ["8.8.4.4", "10.0.0.1"]):
            self.resolver.resolve.return_value = result
            with self.assertRaises(DirectSmartDnsDenied):
                await self.adapter.resolve("example.org", state=safe_state)
        self.resolver.resolve.side_effect = OSError("fixture failure")
        with patch.object(asyncio.get_running_loop(), "getaddrinfo", new=AsyncMock()) as fallback:
            with self.assertRaises(DirectSmartDnsDenied):
                await self.adapter.resolve("example.org", state=safe_state)
            fallback.assert_not_awaited()

    async def test_real_udp_loopback_only(self):
        loop = asyncio.get_running_loop()
        seen = []
        class Fixture(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport
            def datagram_received(self, query, addr):
                seen.append(query)
                qtype = int.from_bytes(query[-4:-2], "big")
                count = int(qtype == 1)
                reply = query[:2] + struct.pack("!5H", 0x8180, 1, count, 0, 0) + query[12:]
                if count:
                    reply += bytes([0xc0, 0x0c]) + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([8, 8, 4, 4])
                self.transport.sendto(reply, addr)
        transport, _ = await loop.create_datagram_endpoint(Fixture, local_addr=("127.0.0.1", 0))
        try:
            # Test-only injection: ordinary configuration rejects private resolver addresses.
            self.adapter._resolver = SmartDNS(["example.org"], ["127.0.0.1"], "udp")
            with patch("tapik_bridge.smartdns.DNS_PORT", transport.get_extra_info("sockname")[1]):
                answer = await self.adapter.resolve("example.org", state=safe_state)
            self.assertEqual(answer.addresses, ("8.8.4.4",))
            self.assertEqual(len(seen), 2)
        finally:
            transport.close()

    async def test_real_tcp_loopback_only(self):
        seen = []
        async def fixture(reader, writer):
            try:
                size = int.from_bytes(await reader.readexactly(2), "big")
                query = await reader.readexactly(size)
                seen.append(query)
                count = int(int.from_bytes(query[-4:-2], "big") == 1)
                reply = query[:2] + struct.pack("!5H", 0x8180, 1, count, 0, 0) + query[12:]
                if count:
                    reply += bytes([0xc0, 0x0c]) + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([8, 8, 4, 4])
                writer.write(struct.pack("!H", len(reply)) + reply)
                await writer.drain()
            finally:
                writer.close()
        listener = await asyncio.start_server(fixture, "127.0.0.1", 0)
        try:
            adapter = DirectSmartDNS.from_config(config(transport="tcp"))
            self.assertEqual(adapter._resolver.transport, "tcp")
            adapter._resolver = SmartDNS(["example.org"], ["127.0.0.1"], "tcp")
            with patch("tapik_bridge.smartdns.DNS_PORT", listener.sockets[0].getsockname()[1]):
                result = await adapter.resolve("example.org", state=safe_state)
            self.assertEqual(result.addresses, ("8.8.4.4",))
            self.assertEqual(len(seen), 2)
        finally:
            listener.close()
            await listener.wait_closed()
