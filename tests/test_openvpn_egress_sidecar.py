"""No external network, tunnel, profile, elevated process or host changes."""
import asyncio
import json
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

from tapik_bridge.openvpn_egress import build_openvpn_egress
from tapik_bridge.upstream import UpstreamError, UpstreamRouter


class SidecarDefinitionTest(unittest.TestCase):
    def test_invalid_or_unattested_options_refused(self):
        for name, port, confirmed in [
            ("direct", 1194, True), ("block", 1194, True), ("a/b", 1234, True),
            ("bad\n", 1234, True), ("a" * 49, 1200, True), ("ovpn", 0, True),
            ("ovpn", 65536, True), ("ovpn", True, True), ("ovpn", 1200, False),
            ("ovpn", 1200, 1),
        ]:
            with self.subTest(name=name, port=port, confirmed=confirmed), self.assertRaises(ValueError):
                build_openvpn_egress(name, port, isolated=confirmed)

    def test_cli_is_preview_only_and_requires_attestation(self):
        cmd = [sys.executable, "-m", "tapik_bridge.openvpn_egress", "--name", "ovpn-office",
               "--port", "15432"]
        self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
        result = subprocess.run([*cmd, "--confirm-isolated"], capture_output=True, check=True)
        self.assertEqual(json.loads(result.stdout),
                         {"name": "ovpn-office", "type": "socks5", "provider": "openvpn-sidecar",
                          "server": "127.0.0.1", "port": 15432, "udp": False})


class SidecarTransportTest(unittest.IsolatedAsyncioTestCase):
    async def test_domain_destination_and_data_via_loopback_sidecar(self):
        async def proxy(reader, writer):
            try:
                self.assertEqual(await reader.readexactly(3), b"\x05\x01\x00")
                writer.write(b"\x05\x00")
                await writer.drain()
                self.assertEqual(await reader.readexactly(4), b"\x05\x01\x00\x03")
                name_len = (await reader.readexactly(1))[0]
                self.assertEqual(await reader.readexactly(name_len), b"example.invalid")
                self.assertEqual(await reader.readexactly(2), (443).to_bytes(2, "big"))
                writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
                await writer.drain()
                writer.write(await reader.readexactly(4))
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        with tempfile.TemporaryDirectory() as base:
            router = UpstreamRouter(base, base)
            async with await asyncio.start_server(proxy, "127.0.0.1", 0) as listener:
                route = build_openvpn_egress("ovpn-office", listener.sockets[0].getsockname()[1], isolated=True)
                await router.configure({"upstreams": [route], "upstream_fallback": "block"})
                up = router.get("ovpn-office")
                reader, writer = await up.open_tcp("example.invalid", 443)
                try:
                    writer.write(b"test")
                    await writer.drain()
                    self.assertEqual(await asyncio.wait_for(reader.readexactly(4), 2), b"test")
                finally:
                    writer.close()
                    await writer.wait_closed()
                self.assertIsNone(await up.open_udp(None))
            with patch("asyncio.open_connection", new=AsyncMock(side_effect=ConnectionRefusedError)) as dial:
                with self.assertRaises(UpstreamError):
                    await up.open_tcp("example.invalid", 443)
                dial.assert_awaited_once_with("127.0.0.1", route["port"])
            await router.close()
