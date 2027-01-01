"""Actual existing Bridge router + strict local SOCKS forwarding, lab only."""
import asyncio
import copy
import socket
import struct
import unittest

from tapik_bridge.egress_policy import EgressDenied
from tapik_bridge.egress_registry import BoundEgressRegistry
from tapik_bridge.upstream import UpstreamRouter


def config(proxy_port=19050):
    return {
        "upstreams": [{"name": "local-tor", "type": "tor", "start": False,
                       "server": "127.0.0.1", "port": proxy_port}],
        "users": [{"name": "alice", "enabled": True}, {"name": "bob", "enabled": True}],
        "upstream_fallback": "block",
        "egress_policy": {"enabled": True, "approved_routes": ["local-tor", "direct"],
                          "users": {
                              "alice": {"allowed": ["local-tor"], "default": "local-tor"},
                              "bob": {"allowed": ["direct"], "default": "direct"},
                          }},
    }


class ConfigTests(unittest.TestCase):
    def test_off_by_default_and_explicit_disabled(self):
        self.assertIsNone(BoundEgressRegistry.from_bridge_config({}))
        self.assertIsNone(BoundEgressRegistry.from_bridge_config(
            {"egress_policy": {"enabled": False}}))
        for value in (None, {}, {"enabled": 1}, {"enabled": False, "users": {}}):
            with self.subTest(value=value), self.assertRaises(EgressDenied):
                BoundEgressRegistry.from_bridge_config({"egress_policy": value})

    def test_only_exact_local_socks_or_existing_local_tor(self):
        entry = config()["upstreams"][0]
        invalid = [
            {**entry, "start": True}, {**entry, "server": "example.org"},
            {**entry, "server": "192.0.2.1"}, {**entry, "server": "localhost"},
            {**entry, "port": "9050"}, {**entry, "port": True},
            {**entry, "port": 0}, {**entry, "port": 65536},
            {**entry, "password": "secret"}, {**entry, "bridges": []},
            {"name": "local-tor", "type": "link", "server": "127.0.0.1", "port": 9050},
            {"name": "local-tor", "type": "socks5", "server": "127.0.0.1", "port": 9050},
        ]
        for bad in invalid:
            c = config()
            c["upstreams"] = [bad]
            with self.subTest(kind=bad.get("type")), self.assertRaises(EgressDenied):
                BoundEgressRegistry.from_bridge_config(c)
        c = config()
        c["upstreams"] = [{"name": "local-tor", "type": "socks5", "server": "::1",
                           "port": 9050, "udp": False}]
        self.assertEqual(BoundEgressRegistry.from_bridge_config(c).endpoints["local-tor"].host, "::1")

    def test_approval_and_account_binding(self):
        for change in ("fallback", "missing", "duplicate", "disabled", "unapproved-direct",
                       "unapproved-account", "duplicate-user", "duplicate-route"):
            c = config()
            if change == "fallback":
                c["upstream_fallback"] = "direct"
            elif change == "missing":
                c["egress_policy"]["approved_routes"].append("unknown")
            elif change == "duplicate":
                c["egress_policy"]["approved_routes"].append("local-tor")
            elif change == "disabled":
                c["users"][0]["enabled"] = False
            elif change == "unapproved-direct":
                c["egress_policy"]["approved_routes"].remove("direct")
            elif change == "unapproved-account":
                c["users"].pop()
            elif change == "duplicate-user":
                c["users"].append(dict(c["users"][0]))
            elif change == "duplicate-route":
                c["upstreams"].append(dict(c["upstreams"][0]))
            with self.subTest(change=change), self.assertRaises(EgressDenied):
                BoundEgressRegistry.from_bridge_config(c)


class RegistryTests(unittest.IsolatedAsyncioTestCase):
    async def test_runtime_registry_matches_exact_endpoint(self):
        c = config()
        binding = BoundEgressRegistry.from_bridge_config(c)
        router = UpstreamRouter("", "")
        await router.configure(c)
        self.assertEqual(binding.available(router), {"local-tor"})
        c["upstreams"][0]["port"] += 1
        await router.configure(c)
        self.assertEqual(binding.available(router), set())
        async def direct():
            self.fail("must not fall back")
        with self.assertRaises(EgressDenied):
            await binding.connect(router, "alice", validated_ip="192.0.2.1", port=8080,
                                  open_direct=direct)
        await router.close()

    async def test_direct_explicit_no_unsupported_transport(self):
        c = config()
        router = UpstreamRouter("", "")
        binding = BoundEgressRegistry.from_bridge_config(c)
        calls = []
        async def direct():
            calls.append("direct")
            return "fixture"
        self.assertEqual(await binding.connect(router, "bob", validated_ip="192.0.2.1",
                                               port=80, open_direct=direct), "fixture")
        for transport in ("udp", "gre", "dns", "UDP"):
            with self.subTest(transport=transport), self.assertRaises(EgressDenied):
                await binding.connect(router, "bob", validated_ip="192.0.2.1", port=80,
                                      transport=transport, open_direct=direct)
        for invalid in ("example.org", "fe80::1%eth0", None):
            with self.subTest(invalid=invalid), self.assertRaises(EgressDenied):
                await binding.connect(router, "bob", validated_ip=invalid, port=80,
                                      open_direct=direct)
        self.assertEqual(calls, ["direct"])

    async def test_local_tor_socks_fixture_transfers_to_synthetic_target(self):
        target_seen = []
        proxy_seen = []
        finished = asyncio.Event()
        async def target_handler(reader, writer):
            try:
                target_seen.append(await reader.readexactly(4))
                writer.write(b"pong")
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()
        target = await asyncio.start_server(target_handler, "127.0.0.1", 0)
        tport = target.sockets[0].getsockname()[1]
        async def proxy_handler(reader, writer):
            other = None
            try:
                if await reader.readexactly(3) != b"\x05\x01\x00":
                    return
                writer.write(b"\x05\x00")
                await writer.drain()
                packet = await reader.readexactly(10)
                proxy_seen.append(packet)
                expected = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", tport)
                if packet != expected:
                    return  # fixture will never forward outside the synthetic target
                r, other = await asyncio.open_connection("127.0.0.1", tport)
                writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
                await writer.drain()
                other.write(await reader.readexactly(4))
                await other.drain()
                writer.write(await r.readexactly(4))
                await writer.drain()
            finally:
                if other:
                    other.close()
                    await other.wait_closed()
                writer.close()
                await writer.wait_closed()
                finished.set()
        proxy = await asyncio.start_server(proxy_handler, "127.0.0.1", 0)
        c = config(proxy.sockets[0].getsockname()[1])
        binding = BoundEgressRegistry.from_bridge_config(c)
        router = UpstreamRouter("", "")
        await router.configure(c)
        async def direct():
            self.fail("must not use direct")
        async with target, proxy:
            reader, writer = await binding.connect(
                router, "alice", validated_ip="127.0.0.1", port=tport,
                requested="local-tor", open_direct=direct)
            try:
                writer.write(b"ping")
                await writer.drain()
                self.assertEqual(await asyncio.wait_for(reader.readexactly(4), 2), b"pong")
                await asyncio.wait_for(finished.wait(), 2)
            finally:
                writer.close()
                await writer.wait_closed()
        self.assertEqual(target_seen, [b"ping"])
        self.assertEqual(len(proxy_seen), 1)
        await router.close()

    async def test_invalid_socks_method_and_connect_reply_fail_closed(self):
        async def direct():
            self.fail("must not use direct")
        for method, reply in [(b"\x04\x00", None), (b"\x05\x02", None),
                              (b"\x05\x00", b"\x04\x00\x00\x01"),
                              (b"\x05\x00", b"\x05\x00\x01\x01"),
                              (b"\x05\x00", b"\x05\x05\x00\x01")]:
            finished = asyncio.Event()
            async def invalid(reader, writer):
                try:
                    await reader.readexactly(3)
                    writer.write(method)
                    await writer.drain()
                    if reply:
                        await reader.readexactly(10)
                        writer.write(reply)
                        await writer.drain()
                finally:
                    writer.close()
                    await writer.wait_closed()
                    finished.set()
            proxy = await asyncio.start_server(invalid, "127.0.0.1", 0)
            c = config(proxy.sockets[0].getsockname()[1])
            router = UpstreamRouter("", "")
            await router.configure(c)
            binding = BoundEgressRegistry.from_bridge_config(c)
            async with proxy:
                with self.assertRaises(EgressDenied):
                    await binding.connect(router, "alice", validated_ip="192.0.2.1",
                                          port=80, open_direct=direct)
                await asyncio.wait_for(finished.wait(), 2)
            await router.close()


if __name__ == "__main__":
    unittest.main()
