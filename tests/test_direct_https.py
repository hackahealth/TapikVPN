"""Isolated direct HTTPS connector with no public sockets or provider calls."""
import asyncio
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import unittest
from dataclasses import replace
from unittest.mock import AsyncMock, patch

from tapik_bridge.direct_https import DirectHTTPSConnector, DirectSmartDnsDenied
from tapik_bridge.direct_smartdns import DirectSmartDNS, DirectDnsResult, DirectAccessState


def state():
    return DirectAccessState(vpn_active=False, vpn_connecting=False, vpn_disconnecting=False,
                             kill_switch_active=False, leak_protection_active=False,
                             direct_egress_confirmed=True, device_egress_entitlement_confirmed=True)


def adapter():
    return DirectSmartDNS.from_config({"direct_smart_dns": {
        "enabled": True, "domains": ["example.org"], "servers": ["8.8.8.8"], "transport": "tcp",
        "direct_provider_authorized": True, "source_ip_visible_acknowledged": True}})


class DirectHttpsGuardTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.dns = adapter()
        self.dns._resolver.resolve = AsyncMock(return_value=["8.8.4.4"])
        self.state = state()
        self.guard = asyncio.Lock()
        self.connector = DirectHTTPSConnector(self.dns, state=lambda: self.state, transition_guard=self.guard)

    async def test_disallowed_input_and_protection_no_network(self):
        with patch("tapik_bridge.direct_https.asyncio.open_connection", new=AsyncMock()) as dial:
            for host, path, method in (("other.org", "/", "GET"), ("8.8.4.4", "/", "GET"),
                                       ("example.org", "//other.org/path", "GET"),
                                       ("example.org", "/x\r\nHost: other.org", "GET"),
                                       ("example.org", "/", "CONNECT"), ("example.org", "http://example.org", "GET")):
                with self.assertRaises(DirectSmartDnsDenied):
                    await self.connector.fetch(host, path=path, method=method)
            for field in ("vpn_active", "vpn_connecting", "vpn_disconnecting",
                          "kill_switch_active", "leak_protection_active"):
                for val in (True, None):
                    self.state = replace(state(), **{field: val})
                    with self.assertRaises(DirectSmartDnsDenied):
                        await self.connector.fetch("example.org")
            for field in ("direct_egress_confirmed", "device_egress_entitlement_confirmed"):
                self.state = replace(state(), **{field: False})
                with self.assertRaises(DirectSmartDnsDenied):
                    await self.connector.fetch("example.org")
            dial.assert_not_awaited()
        self.dns._resolver.resolve.assert_not_awaited()

    async def test_guard_busy_no_dns_or_connection(self):
        await self.guard.acquire()
        try:
            with patch("tapik_bridge.direct_https._LOCK_TIMEOUT", 0.01):
                with self.assertRaises(DirectSmartDnsDenied):
                    await self.connector.fetch("example.org")
        finally:
            self.guard.release()
        self.dns._resolver.resolve.assert_not_awaited()

    async def test_state_changes_on_dns_result_before_connection(self):
        async def resolving(host):
            self.assertTrue(self.guard.locked())
            self.state = replace(state(), kill_switch_active=True)
            return ["8.8.4.4"]
        self.dns._resolver.resolve = resolving
        with patch("tapik_bridge.direct_https.asyncio.open_connection", new=AsyncMock()) as dial:
            with self.assertRaises(DirectSmartDnsDenied):
                await self.connector.fetch("example.org")
            dial.assert_not_awaited()
        self.assertFalse(self.guard.locked())

    async def test_connector_defense_against_private_or_mismatched_result(self):
        with patch("tapik_bridge.direct_https.asyncio.open_connection", new=AsyncMock()) as dial:
            for result in (DirectDnsResult("example.org", 443, ("127.0.0.1",)),
                           DirectDnsResult("example.org", 443, ("8.8.4.4", "10.0.0.1")),
                           DirectDnsResult("other.org", 443, ("8.8.4.4",)),
                           DirectDnsResult("example.org", 80, ("8.8.4.4",)),
                           DirectDnsResult("example.org", 443, ("8.8.4.4",), tls_required=False)):
                self.dns.resolve = AsyncMock(return_value=result)
                with self.assertRaises(DirectSmartDnsDenied):
                    await self.connector.fetch("example.org")
            dial.assert_not_awaited()

    async def test_unverified_ssl_context_never_dials(self):
        insecure = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        insecure.check_hostname = False
        insecure.verify_mode = ssl.CERT_NONE
        with patch("tapik_bridge.direct_https.ssl.create_default_context", return_value=insecure), patch(
                "tapik_bridge.direct_https.asyncio.open_connection", new=AsyncMock()) as dial:
            with self.assertRaises(DirectSmartDnsDenied):
                await self.connector.fetch("example.org")
            dial.assert_not_awaited()

    async def test_failed_dial_never_falls_back(self):
        with patch("tapik_bridge.direct_https.asyncio.open_connection", new=AsyncMock(side_effect=OSError("fixture"))) as dial:
            with self.assertRaises(DirectSmartDnsDenied):
                await self.connector.fetch("example.org")
            dial.assert_awaited_once()
            args, kwargs = dial.call_args
            self.assertEqual(args, ("8.8.4.4", 443))
            self.assertEqual(kwargs["server_hostname"], "example.org")
            self.assertEqual(kwargs["flags"], socket.AI_NUMERICHOST)
            self.assertEqual(kwargs["ssl"].verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(kwargs["ssl"].check_hostname)


@unittest.skipUnless(shutil.which("openssl"), "openssl needed for local certificate fixture")
class DirectHttpsLoopbackTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        cert, key = os.path.join(self.tmp.name, "cert.pem"), os.path.join(self.tmp.name, "key.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=example.org",
                        "-addext", "subjectAltName=DNS:example.org"], capture_output=True, check=True)
        self.trust = ssl.create_default_context(cafile=cert)
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(cert, key)
        self.sni = []
        server_context.set_servername_callback(lambda sock, name, ctx: self.sni.append(name))
        self.requests = []
        self.response = b"HTTP/1.1 302 Found\r\nLocation: https://other.org/\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        async def serve(reader, writer):
            try:
                self.requests.append(await reader.readuntil(b"\r\n\r\n"))
                writer.write(self.response)
                await writer.drain()
            except (OSError, asyncio.IncompleteReadError):
                pass
            finally:
                writer.close()
        self.listener = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=server_context)
        self.port = self.listener.sockets[0].getsockname()[1]
        self.dns = adapter()
        self.dns._resolver.resolve = AsyncMock(return_value=["8.8.4.4"])
        self.state = state()
        self.guard = asyncio.Lock()
        self.connector = DirectHTTPSConnector(self.dns, state=lambda: self.state, transition_guard=self.guard)
        self.real_dial = asyncio.open_connection

    async def asyncTearDown(self):
        self.listener.close()
        await self.listener.wait_closed()

    async def redirect_to_fixture(self, ip, port, **kwargs):
        self.assertEqual((ip, port), ("8.8.4.4", 443))
        self.assertTrue(self.guard.locked())
        self.assertEqual(kwargs["flags"], socket.AI_NUMERICHOST)
        return await self.real_dial("127.0.0.1", self.port, **kwargs)

    async def test_tls_hostname_host_header_and_redirect_not_followed(self):
        with patch("tapik_bridge.direct_https.ssl.create_default_context", return_value=self.trust), patch(
                "tapik_bridge.direct_https.asyncio.open_connection", side_effect=self.redirect_to_fixture) as dial:
            result = await self.connector.fetch("example.org", path="/one?x=1", method="HEAD")
        self.assertEqual((result.server_name, result.status, result.truncated), ("example.org", 302, False))
        self.assertIn(b"Location: https://other.org/", result.raw_response)
        self.assertEqual(self.sni, ["example.org"])
        self.assertEqual(self.requests, [b"HEAD /one?x=1 HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n"])
        # No redirect is followed.
        dial.assert_awaited_once()
        self.assertFalse(self.guard.locked())

    async def test_invalid_destination_certificate_is_rejected(self):
        with patch("tapik_bridge.direct_https.ssl.create_default_context", return_value=self.trust), patch(
                "tapik_bridge.direct_https.asyncio.open_connection", side_effect=self.redirect_to_fixture):
            with self.assertRaises(DirectSmartDnsDenied):
                await self.connector.fetch("sub.example.org")  # trusted certificate only names example.org
        self.assertEqual(self.sni, ["sub.example.org"])
        self.assertEqual(self.requests, [])

    async def test_state_changes_after_dial_prevents_any_http_request(self):
        async def transitioned(*args, **kwargs):
            stream = await self.redirect_to_fixture(*args, **kwargs)
            self.state = replace(state(), vpn_connecting=True)
            return stream
        with patch("tapik_bridge.direct_https.ssl.create_default_context", return_value=self.trust), patch(
                "tapik_bridge.direct_https.asyncio.open_connection", side_effect=transitioned):
            with self.assertRaises(DirectSmartDnsDenied):
                await self.connector.fetch("example.org")
        await asyncio.sleep(0.01)
        self.assertEqual(self.requests, [])
        self.assertFalse(self.guard.locked())

    async def test_response_limit(self):
        self.response = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + bytes(200)
        with patch("tapik_bridge.direct_https.ssl.create_default_context", return_value=self.trust), patch(
                "tapik_bridge.direct_https.asyncio.open_connection", side_effect=self.redirect_to_fixture), patch(
                "tapik_bridge.direct_https._MAX_RESPONSE", 100):
            result = await self.connector.fetch("example.org")
        self.assertTrue(result.truncated)
        self.assertEqual(len(result.raw_response), 100)
