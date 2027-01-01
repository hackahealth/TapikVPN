"""Phase 7: automatic protocol order and the split ClientHello to the Bridge."""
import asyncio
import os
import ssl
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from tapik_bridge import autoprotocol, tlsfragment  # noqa: E402
from tapik_bridge.client import BridgeClient  # noqa: E402
from test_bridge_doh import make_cert  # noqa: E402

PROFILES = [
    {"name": "ovpn", "protocol": "OpenVPN", "port": "1194"},
    {"name": "wg", "protocol": "WireGuard", "port": "51820"},
    {"name": "bridge", "protocol": "Tapik Bridge", "port": "443"},
    {"name": "hy2", "protocol": "VLESS / Trojan Link", "proxy_link": "hysteria2://x@h:443"},
    {"name": "reality", "protocol": "VLESS / Trojan Link", "proxy_link": "vless://u@h:8443?security=reality"},
    {"name": "tor", "protocol": "Tor Network"},
]


def verdict(flags=None, advice=None, bridge="ok"):
    return {"flags": flags or {}, "advice": advice or {}, "bridge": {"status": bridge}}


class RankTest(unittest.TestCase):
    def names(self, v):
        return [r["profile"]["name"] for r in autoprotocol.rank(PROFILES, v)]

    def test_clean_network_keeps_the_users_order(self):
        self.assertEqual(self.names(verdict()), [p["name"] for p in PROFILES])

    def test_udp_blocked_sends_udp_protocols_to_the_end(self):
        order = self.names(verdict({"quic_blocked": True}))
        self.assertEqual(order[-2:], ["wg", "hy2"])

    def test_dpi_prefers_https_lookalikes_and_tor_over_signatures(self):
        order = self.names(verdict({"sni_dpi": True}))
        self.assertEqual(order[:2], ["bridge", "reality"])
        self.assertLess(order.index("tor"), order.index("ovpn"))

    def test_filtered_ports_and_unreachable_bridge(self):
        order = self.names(verdict({"alt_ports_blocked": True}, bridge="unreachable"))
        self.assertEqual(order[-1], "bridge")
        self.assertLess(order.index("tor"), order.index("ovpn"))

    def test_blocked_bridge_tls_suggests_split(self):
        ranked = autoprotocol.rank(PROFILES, verdict(advice={"split_modes": ["rec_split_2"]}, bridge="blocked_tls"))
        bridge = next(r for r in ranked if r["profile"]["name"] == "bridge")
        self.assertEqual(bridge["fragment"], "rec_split_2")
        self.assertIn("rec_split_2", autoprotocol.explain(ranked))

    def test_kind_names(self):
        self.assertEqual(autoprotocol.kind({"protocol": "Tapik Bridge", "bridge_transport": "wireguard"}), "wireguard")
        self.assertEqual(autoprotocol.kind({"protocol": "L2TP/IPsec"}), "l2tp")
        self.assertEqual(autoprotocol.kind({"protocol": "VLESS / Trojan Link", "proxy_link": "tuic://a@b:1"}), "tuic")


class FragmentTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        cert, key = make_cert(self.tmp.name, ["127.0.0.1"])
        sctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        sctx.load_cert_chain(cert, key)
        self.cctx = ssl.create_default_context(cafile=cert)

        async def echo(reader, writer):
            writer.write(b"echo " + await reader.readline())
            await writer.drain()
            writer.close()
        self.tls = await asyncio.start_server(echo, "127.0.0.1", 0, ssl=sctx)
        tls_port = self.tls.sockets[0].getsockname()[1]
        async def spy(reader, writer):           # forwards the real TCP stream
            ur, uw = await asyncio.open_connection("127.0.0.1", tls_port)
            data = await reader.read(65536)
            uw.write(data)

            async def pipe(a, b):
                try:
                    while chunk := await a.read(65536):
                        b.write(chunk)
                        await b.drain()
                finally:
                    b.close()
            await asyncio.gather(pipe(reader, uw), pipe(ur, writer), return_exceptions=True)
        self.spy = await asyncio.start_server(spy, "127.0.0.1", 0)
        self.port = self.spy.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        self.tls.close()
        self.spy.close()
        self.tmp.cleanup()

    async def test_every_mode_completes_a_real_handshake(self):
        sender_writes = {}
        original_transport = tlsfragment.FragmentingTransport

        class RecordingInner:
            def __init__(self, inner, mode):
                self.inner, self.mode = inner, mode

            def __getattr__(self, name):
                return getattr(self.inner, name)

            def write(self, data):
                sender_writes[self.mode].append(len(data))
                self.inner.write(data)

        class ObservedTransport(original_transport):
            def __init__(self, inner, mode, sni, loop):
                sender_writes[mode] = []
                super().__init__(RecordingInner(inner, mode), mode, sni, loop)

        # Assert the exact writes sent to the unchanged underlying TCP transport,
        # not recv() chunk boundaries: TCP is a byte stream and may coalesce writes.
        # A real TLS handshake/echo is still exercised through the forwarding socket.
        with patch.object(tlsfragment, "FragmentingTransport", ObservedTransport):
            for mode in tlsfragment.MODES:
                reader, writer = await tlsfragment.open_connection(
                    "127.0.0.1", self.port, self.cctx, "127.0.0.1", mode)
                writer.write(mode.encode() + b"\n")
                await writer.drain()
                self.assertEqual(await reader.readline(), b"echo " + mode.encode() + b"\n")
                self.assertIsNotNone(writer.get_extra_info("ssl_object"))
                writer.close()
        self.assertEqual(set(sender_writes), set(tlsfragment.MODES))
        self.assertEqual(sender_writes["split_2b"][0], 2)
        self.assertEqual(sender_writes["split_5b"][0], 5)
        self.assertTrue(all(len(writes) > 1 for writes in sender_writes.values()))

    def test_split_first_record(self):
        from tapik_bridge.diagnose import wire
        hello = wire.build_client_hello("example.com", rand=lambda n: bytes(n))
        record = wire.tls_record(hello) + b"tail"
        parts = tlsfragment.split_first_record(record, "example.com", "rec_split_5")
        self.assertEqual(parts[-1], (b"tail", 0.0))
        self.assertEqual(tlsfragment.split_first_record(b"\x17abc", "x", "split_2b"), [(b"\x17abc", 0.0)])
        with self.assertRaises(ValueError):
            tlsfragment.split_first_record(record, "x", "nope")

    def test_client_option_is_validated(self):
        self.assertEqual(BridgeClient("h", 443, "u", "p", tls_fragment="split_2b").tls_fragment, "split_2b")
        with self.assertRaises(ValueError):
            BridgeClient("h", 443, "u", "p", tls_fragment="bogus")


if __name__ == "__main__":
    unittest.main()
