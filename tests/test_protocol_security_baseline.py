"""Authorized loopback-only defensive TLS/authentication baseline.

No external targets, packet captures, scanning, server address inputs or
production credentials. This suite does not measure censorship/evasion.
"""
import asyncio
import base64
import functools
import json
import logging
import os
import ssl
import tempfile
import time
import unittest
from unittest.mock import AsyncMock, patch

from tapik_bridge.client import BridgeClient
from tapik_bridge.protocol import (AUTH_COOKIE, BridgeError, CMD_PING, ST_OK,
                                  WSStream, make_token, parse_http_head, read_http_head)
from tapik_bridge.server import BridgeServer, build_ssl_context, generate_cert


class ProtocolSecurityBaseline(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.certificate = os.path.join(self.tmp.name, "cert.pem")
        self.key = os.path.join(self.tmp.name, "key.pem")
        generate_cert(self.certificate, self.key, "bridge.test")
        self.context, _ = build_ssl_context(self.certificate, self.key)
        self.server = BridgeServer("unused.json")
        self.password = "SYNTHETIC-FIXTURE-PASSWORD"
        self.server.apply_config({"path": "/fixture", "ws_path": "/standard", "allow_private": True,
                                  "users": [{"name": "fixture", "password": self.password,
                                             "ports": [443]}]})
        self.bridge = await asyncio.start_server(functools.partial(self.server._handle, 443), "127.0.0.1", 0, ssl=self.context)
        self.port = self.bridge.sockets[0].getsockname()[1]
        self.clients = []
        self.listeners = [self.bridge]

    async def asyncTearDown(self):
        for client in self.clients:
            await client.stop_async()
        for user in self.server.users.values():
            user.close_all()
        for listener in self.listeners:
            listener.close()
            await listener.wait_closed()
        await asyncio.sleep(.03)

    def trust_context(self, *, version=None, alpn=("http/1.1",)):
        context = ssl.create_default_context(cafile=self.certificate)
        context.set_alpn_protocols(list(alpn))
        if version is not None:
            context.minimum_version = version
            context.maximum_version = version
        return context

    def client(self, domain="", password=None, *, mux=True, tls=True, port=None):
        c = BridgeClient("127.0.0.1", port or self.port, "fixture", password or self.password,
                         use_tls=tls, domain=domain, path="/fixture", use_mux=mux,
                         client_platform="test", client_version="fixture",
                         known_hosts_path=os.path.join(self.tmp.name, "pins.json"),
                         connect_timeout=2, log=lambda _: None, device_id="baseline-device")
        self.clients.append(c)
        return c

    async def open_tls(self, context=None, port=None):
        return await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port or self.port,
                       ssl=context or self.trust_context(), server_hostname="bridge.test"), 3)

    async def read_head(self, reader):
        raw = await asyncio.wait_for(read_http_head(reader), 2)
        self.assertIsNotNone(raw)
        parts, headers, extra = parse_http_head(raw)
        return int(parts[1]), headers, extra

    async def close(self, writer):
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 1)
        except (OSError, asyncio.TimeoutError):
            writer.transport.abort()

    async def upgrade(self, path="/fixture", token=None, *, key=True):
        reader, writer = await self.open_tls()
        parts = [f"GET {path} HTTP/1.1", "Host: bridge.test", "Connection: Upgrade", "Upgrade: websocket",
                 "Sec-WebSocket-Version: 13"]
        if key:
            parts.append("Sec-WebSocket-Key: " + base64.b64encode(os.urandom(16)).decode("ascii"))
        if token is not None:
            parts.append(f"Cookie: {AUTH_COOKIE}={token}")
        writer.write(("\r\n".join(parts) + "\r\n\r\n").encode("ascii"))
        await writer.drain()
        return reader, writer

    async def test_tls_minimum_version_alpn_and_hostname(self):
        self.assertEqual(self.context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertEqual(self.client()._ssl_context().minimum_version, ssl.TLSVersion.TLSv1_2)
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            if version == ssl.TLSVersion.TLSv1_3 and not ssl.HAS_TLSv1_3:
                continue
            reader, writer = await self.open_tls(self.trust_context(version=version))
            try:
                sock = writer.get_extra_info("ssl_object")
                expected = "TLSv1.2" if version == ssl.TLSVersion.TLSv1_2 else "TLSv1.3"
                self.assertEqual(sock.version(), expected)
                self.assertEqual(sock.selected_alpn_protocol(), "http/1.1")
            finally:
                await self.close(writer)
        # TLS 1.1 must not establish a session (whether rejected by local TLS
        # runtime or server min-version enforcement).
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            old = self.trust_context(version=ssl.TLSVersion.TLSv1_1)
            with self.assertRaises((ssl.SSLError, ConnectionError, ValueError)):
                await self.open_tls(old)
        # The current server does not negotiate HTTP/2.
        _, writer = await self.open_tls(self.trust_context(alpn=("h2",)))
        try:
            self.assertIsNone(writer.get_extra_info("ssl_object").selected_alpn_protocol())
        finally:
            await self.close(writer)

    async def test_real_ca_domain_verification_and_pin_mismatch(self):
        trust = self.trust_context()
        with patch("tapik_bridge.client.ssl.create_default_context", return_value=trust):
            self.assertEqual((await self.client(domain="bridge.test").ping())["user"], "fixture")
            with self.assertRaises(BridgeError):
                await self.client(domain="wrong.test").ping()
        pinned = self.client()
        await pinned.ping()
        pins = os.path.join(self.tmp.name, "pins.json")
        with open(pins, encoding="utf-8") as f:
            saved = json.load(f)
        self.assertTrue(saved)
        with open(pins, "w", encoding="utf-8") as f:
            json.dump({key: "00" * 32 for key in saved}, f)
        with self.assertRaises(BridgeError):
            await self.client().ping()

    async def test_unauthenticated_and_replayed_upgrade_never_relays(self):
        self.server.open_route = AsyncMock(side_effect=AssertionError("rejected client reached relay"))
        valid = make_token("fixture", self.password)
        bad = ("malformed", make_token("fixture", "WRONG_FIXTURE_PASSWORD"),
               make_token("other", self.password), make_token("fixture", self.password, now=0))
        with self.assertLogs("tapik_bridge.server", level=logging.INFO) as logs:
            for case in (None, *bad):
                reader, writer = await self.upgrade(token=case)
                try:
                    status, _, _ = await self.read_head(reader)
                    self.assertEqual(status, 404)
                finally:
                    await self.close(writer)
            reader, writer = await self.upgrade(token=valid, key=False)
            try:
                self.assertEqual((await self.read_head(reader))[0], 404)
            finally:
                await self.close(writer)
            reader, writer = await self.upgrade(token=valid)
            try:
                status, _, extra = await self.read_head(reader)
                self.assertEqual(status, 101)
                ws = WSStream(reader, writer, is_client=True, initial=extra)
                await ws.write_message(bytes([CMD_PING]) + b"{}")
                reply = await asyncio.wait_for(ws.read_message(), 2)
                self.assertEqual(reply[0], ST_OK)
                ws.close()
            finally:
                await self.close(writer)
            reader, writer = await self.upgrade(token=valid)
            try:
                self.assertEqual((await self.read_head(reader))[0], 404)
            finally:
                await self.close(writer)
        self.server.open_route.assert_not_awaited()
        self.assertFalse(self.server.users["fixture"].streams)
        logged = "\n".join(logs.output)
        for secret in (self.password, "WRONG_FIXTURE_PASSWORD", valid, *bad[1:]):
            self.assertNotIn(secret, logged)

    async def test_optional_standard_inbounds_require_auth(self):
        self.server.open_route = AsyncMock(side_effect=AssertionError("unauthenticated relay"))
        # Optional standard WebSocket path intentionally upgrades before its
        # separate VLESS/Trojan authentication; upgrade alone is not authorization.
        reader, writer = await self.upgrade(path="/standard")
        try:
            status, _, extra = await self.read_head(reader)
            self.assertEqual(status, 101)
            ws = WSStream(reader, writer, is_client=True, initial=extra)
            await ws.write_message(bytes(64))  # synthetic invalid standard-protocol credential
            self.assertIsNone(await asyncio.wait_for(ws.read_message(), 2))
        finally:
            await self.close(writer)
        # Raw TLS Trojan path also rejects a synthetic invalid authentication value.
        import hashlib
        reader, writer = await self.open_tls()
        try:
            writer.write(hashlib.sha224(b"wrong-local-fixture").hexdigest().encode("ascii") + b"\r\n")
            await writer.drain()
            self.assertEqual(await asyncio.wait_for(reader.read(1), 2), b"")
        finally:
            await self.close(writer)
        self.server.config["protocols"] = {"vless": False, "trojan": False, "http": True, "socks": True}
        reader, writer = await self.upgrade(path="/standard")
        try:
            self.assertEqual((await self.read_head(reader))[0], 404)
        finally:
            await self.close(writer)
        # HTTPS proxy challenges before relaying; plaintext proxy fixture is a
        # separately configured, trusted loopback inner link.
        for auth in (None, "wrong:fixture"):
            reader, writer = await self.open_tls()
            try:
                headers = ["CONNECT 127.0.0.1:1 HTTP/1.1", "Host: localhost"]
                if auth:
                    headers.append("Proxy-Authorization: Basic " + base64.b64encode(auth.encode()).decode())
                writer.write(("\r\n".join(headers) + "\r\n\r\n").encode())
                await writer.drain()
                self.assertEqual((await self.read_head(reader))[0], 407)
            finally:
                await self.close(writer)
        plain = await asyncio.start_server(functools.partial(self.server._handle_proxy, 443), "127.0.0.1", 0)
        self.listeners.append(plain)
        reader, writer = await asyncio.open_connection("127.0.0.1", plain.sockets[0].getsockname()[1])
        try:
            writer.write(b"\x05\x01\x02")
            await writer.drain()
            self.assertEqual(await asyncio.wait_for(reader.readexactly(2), 2), b"\x05\x02")
            writer.write(b"\x01\x07fixture\x05wrong")
            await writer.drain()
            response = await asyncio.wait_for(reader.readexactly(2), 2)
            self.assertNotEqual(response[1], 0)
        finally:
            await self.close(writer)
        self.server.open_route.assert_not_awaited()

    async def test_actual_legacy_and_mux_authenticated_echo(self):
        async def echo(reader, writer):
            try:
                data = await reader.read(1024)
                writer.write(data)
                await writer.drain()
            finally:
                await self.close(writer)
        listener = await asyncio.start_server(echo, "127.0.0.1", 0)
        self.listeners.append(listener)
        target_port = listener.sockets[0].getsockname()[1]
        for mux in (False, True):
            c = self.client(mux=mux)
            stream = await c._open_stream(host="127.0.0.1", port=target_port)
            await stream.write(b"local-baseline")
            self.assertEqual(await asyncio.wait_for(stream.read(), 2), b"local-baseline")
            stream.close()
            await c.stop_async()

    async def test_idle_header_timeout_closes_without_relay(self):
        self.server.open_route = AsyncMock(side_effect=AssertionError("idle TLS reached relay"))
        with patch("tapik_bridge.server.HEAD_TIMEOUT", .08):
            reader, writer = await self.open_tls()
            try:
                self.assertEqual(await asyncio.wait_for(reader.read(1), 2), b"")
            finally:
                await self.close(writer)
        self.server.open_route.assert_not_awaited()

    async def test_plaintext_inner_link_explicit_fixture(self):
        # Compatibility only; never expose plaintext credentials/transport publicly.
        self.server.config["tls"] = False
        inner = await asyncio.start_server(functools.partial(self.server._handle, 443), "127.0.0.1", 0)
        self.listeners.append(inner)
        c = self.client(tls=False, port=inner.sockets[0].getsockname()[1])
        with self.assertLogs("tapik_bridge.server", level=logging.INFO) as logs:
            self.assertEqual((await c.ping())["user"], "fixture")
        self.assertNotIn(self.password, "\n".join(logs.output))

    async def test_ordinary_request_to_bridge_default_response(self):
        self.server.open_route = AsyncMock(side_effect=AssertionError("ordinary HTTP reached relay"))
        reader, writer = await self.open_tls()
        try:
            writer.write(b"GET /fixture HTTP/1.1\r\nHost: bridge.test\r\nConnection: close\r\n\r\n")
            await writer.drain()
            status, _, _ = await self.read_head(reader)
            self.assertEqual(status, 404)
        finally:
            await self.close(writer)
        self.server.open_route.assert_not_awaited()

    async def test_ordinary_https_comparison_coarse_application_metrics(self):
        payload = b"local ordinary HTTPS fixture"
        async def web(reader, writer):
            try:
                await asyncio.wait_for(read_http_head(reader), 2)
                writer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " +
                             str(len(payload)).encode() + b"\r\n\r\n" + payload)
                await writer.drain()
            finally:
                await self.close(writer)
        webserver = await asyncio.start_server(web, "127.0.0.1", 0, ssl=self.context)
        self.listeners.append(webserver)
        start = time.monotonic()
        reader, writer = await self.open_tls(port=webserver.sockets[0].getsockname()[1])
        try:
            writer.write(b"GET / HTTP/1.1\r\nHost: bridge.test\r\nConnection: close\r\n\r\n")
            await writer.drain()
            status, headers, extra = await self.read_head(reader)
            size = int(headers["content-length"])
            data = extra + await reader.readexactly(size-len(extra))
            self.assertEqual((status, data), (200, payload))
        finally:
            await self.close(writer)
        ordinary_ms = (time.monotonic() - start) * 1000
        start = time.monotonic()
        info = await self.client().ping()
        bridge_ms = (time.monotonic() - start) * 1000
        def coarse(ms):
            return "<100 ms" if ms < 100 else "100–1000 ms" if ms < 1000 else ">1000 ms"
        def size_bucket(count):
            return "<256 B" if count < 256 else "256–1024 B" if count <= 1024 else ">1024 B"
        print("Local synthetic application-only comparison:", json.dumps({
            "ordinary HTTPS": {"response": size_bucket(len(payload)), "elapsed": coarse(ordinary_ms)},
            "authenticated Bridge ping": {"response": size_bucket(len(json.dumps(info).encode())), "elapsed": coarse(bridge_ms)},
        }, ensure_ascii=False))
