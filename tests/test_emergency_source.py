"""Metadata-only source adapter: mocked transport and real isolated POSIX cache."""
import base64
import io
import json
import os
import pathlib
import socket
import ssl
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tapik_bridge.emergency_cache import CatalogCache, STATE_FILE
from tapik_bridge.emergency_pool import CatalogError, DOMAIN, MAX_ENVELOPE
from tapik_bridge import emergency_source as source

NOW = 1700000000
ORIGIN = "https://catalog.example.com"


def _record(address):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    peer = (address, 443, 0, 0) if family == socket.AF_INET6 else (address, 443)
    return family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", peer


def _response(body=b"{}", headers=None, status=b"HTTP/1.1 200 OK"):
    if headers is None:
        headers = [b"Content-Type: application/json", b"Content-Length: " + str(len(body)).encode()]
    return status + b"\r\n" + b"\r\n".join(headers) + b"\r\n\r\n" + body


class FakeStream:
    def __init__(self, body, *, chunk=4096):
        self.body = io.BytesIO(body)
        self.chunk = chunk
        self.timeouts = []
        self.sent = []

    def settimeout(self, timeout):
        self.timeouts.append(timeout)

    def recv(self, size):
        return self.body.read(min(self.chunk, size))

    def sendall(self, data):
        self.sent.append(data)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


class SourceBoundaryTest(unittest.TestCase):
    def test_exact_https_origin_and_port(self):
        self.assertEqual(source._origin(ORIGIN), "catalog.example.com")
        self.assertEqual(source._origin("https://CATALOG.example.com:443/"), "catalog.example.com")
        rejected = ["http://catalog.example.com", ORIGIN + "/other", ORIGIN + "?secret",
                    ORIGIN + "#fragment", ORIGIN + "?", ORIGIN + "#", "https://catalog.example.com:444",
                    "https://user:password@catalog.example.com", "https://127.0.0.1",
                    "https://[::1]", "https://foo.localhost", "https://foo.local",
                    "https://foo.internal", "https://foo.onion", "https://foo.invalid", "https://localhost", "https://catalog.example.com. ",
                    "https://catalog.example.com\\@evil.example.com", "https://catalog.example.com\n",
                    "https://catalog.example.com:0443", "https:// catalog.example.com"]
        for origin in rejected:
            with self.subTest(origin=origin), self.assertRaises(CatalogError):
                source._origin(origin)

    def test_dns_checks_all_before_connection(self):
        for addresses in [("127.0.0.1",), ("10.0.0.1",), ("169.254.169.254",),
                          ("192.168.1.1",), ("100.64.0.1",), ("224.0.0.1",),
                          ("::1",), ("fc00::1",), ("fe80::1",), ("::ffff:127.0.0.1",),
                          ("64:ff9b::7f00:1",), ("2002:7f00:1::",),
                          ("8.8.8.8", "127.0.0.1")]:
            with self.subTest(addresses=addresses), self.assertRaises(CatalogError):
                source._resolve("catalog.example.com", time.monotonic() + 2,
                                resolver=lambda *args: [_record(a) for a in addresses])
        actual = source._resolve("catalog.example.com", time.monotonic() + 2,
                                 resolver=lambda *args: [_record("8.8.8.8"), _record("2606:4700::1111"),
                                                        _record("8.8.8.8")])
        self.assertEqual(actual, [(socket.AF_INET, "8.8.8.8"), (socket.AF_INET6, "2606:4700::1111")])

    def test_dns_deadline_limits_stuck_resolver(self):
        release = threading.Event()
        entered = threading.Event()
        finished = threading.Event()

        def stuck(*args):
            entered.set()
            release.wait(3)
            finished.set()
            return [_record("8.8.8.8")]

        try:
            started = time.monotonic()
            with self.assertRaises(CatalogError):
                source._resolve("catalog.example.com", started + 0.1, resolver=stuck)
            self.assertTrue(entered.is_set())
            self.assertLess(time.monotonic() - started, 1)
            # A second attempt while the OS worker is still blocked must not spawn another.
            never = Mock()
            with self.assertRaises(CatalogError):
                source._resolve("catalog.example.com", time.monotonic() + 0.1, resolver=never)
            never.assert_not_called()
        finally:
            release.set()
            self.assertTrue(finished.wait(1))
            self.assertTrue(source._DNS_SLOT.acquire(timeout=1))
            source._DNS_SLOT.release()

    def test_https_pins_numeric_destination_and_verifies_hostname(self):
        raw = Mock()
        raw.__enter__ = Mock(return_value=raw)
        raw.__exit__ = Mock(return_value=False)
        stream = FakeStream(_response())
        ctx = Mock()
        ctx.wrap_socket.return_value = stream
        with patch.object(source, "_resolve", return_value=[(socket.AF_INET, "8.8.8.8")]), \
                patch.object(source.socket, "socket", return_value=raw) as create, \
                patch.object(source.ssl, "create_default_context", return_value=ctx):
            self.assertEqual(source._https_catalog("catalog.example.com"), b"{}")
        create.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        raw.connect.assert_called_once_with(("8.8.8.8", 443))
        ctx.wrap_socket.assert_called_once_with(raw, server_hostname="catalog.example.com")
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertIn(b"GET /tapikpool/catalog.json HTTP/1.1\r\nHost: catalog.example.com\r\n", stream.sent[0])
        self.assertNotIn(b"Authorization", stream.sent[0])
        self.assertNotIn(b"Cookie", stream.sent[0])

    def test_response_rejects_redirect_compression_duplicate_and_lengths(self):
        headers = [b"Content-Type: application/json", b"Content-Length: 2"]
        bad = [
            _response(status=b"HTTP/1.1 302 Found", headers=headers + [b"Location: https://other.example.com"]),
            _response(headers=headers + [b"Location: https://other.example.com"]),
            _response(headers=headers + [b"Transfer-Encoding: chunked"]),
            _response(headers=headers + [b"Content-Encoding: gzip"]),
            _response(headers=headers + [b"content-length: 2"]),
            _response(headers=[b"Content-Type: application/json"]),
            _response(headers=[b"Content-Type: application/json", b"Content-Length: 131073"]),
            _response(headers=[b"Content-Type: text/html", b"Content-Length: 2"]),
            _response(headers=[b"Content-Type: application/json", b"Content-Length: 3"]),
            _response(body=b"longer", headers=headers),
            _response(headers=headers + [b"X-Test: " + b"x" * source.MAX_HEADERS]),
        ]
        for response in bad:
            with self.subTest(response=response[:80]), self.assertRaises(CatalogError):
                source._read_response(FakeStream(response), time.monotonic() + 1)
        self.assertEqual(source._read_response(FakeStream(_response(), chunk=1), time.monotonic() + 1), b"{}")

    def test_absolute_response_deadline_not_just_inactivity_timeout(self):
        ticks = [0.0]

        def clock():
            ticks[0] += 0.1
            return ticks[0]

        stream = FakeStream(_response(), chunk=1)
        with self.assertRaises(CatalogError):
            source._read_response(stream, 0.5, clock=clock)
        self.assertTrue(stream.timeouts)
        self.assertTrue(all(0 < t <= 0.5 for t in stream.timeouts))

    def test_certificate_failure_is_generic(self):
        raw = Mock()
        raw.__enter__ = Mock(return_value=raw)
        raw.__exit__ = Mock(return_value=False)
        ctx = Mock()
        ctx.wrap_socket.side_effect = ssl.SSLCertVerificationError("synthetic secret")
        with patch.object(source, "_resolve", return_value=[(socket.AF_INET, "8.8.8.8")]), \
                patch.object(source.socket, "socket", return_value=raw), \
                patch.object(source.ssl, "create_default_context", return_value=ctx):
            with self.assertRaises(CatalogError) as err:
                source._https_catalog("catalog.example.com")
        self.assertNotIn("secret", str(err.exception))


@unittest.skipUnless(os.name == "posix", "POSIX enrolled cache")
class CacheSourceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = pathlib.Path(tmp.name) / "catalog"
        self.key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        self.cache = CatalogCache.enroll(self.path, self.key.public_key(), now=NOW)

    def envelope(self, sequence, issued=NOW, expires=NOW + 20, label="local-metadata", key=None):
        payload = json.dumps({"version": 1, "sequence": sequence, "issued_at": issued, "expires_at": expires,
            "entries": [{"id": label, "trust": "owned", "expires_at": expires}], "revoked": []}).encode()
        return json.dumps({"payload": base64.b64encode(payload).decode(),
                           "signature": base64.b64encode((key or self.key).sign(DOMAIN + payload)).decode()}).encode()

    def test_disabled_never_calls_transport(self):
        transport = Mock()
        for enabled in (False, 1, "true", None):
            with self.assertRaises(CatalogError):
                source.refresh_authorized_catalog(ORIGIN, self.cache, enabled=enabled, transport=transport)
        with self.assertRaises(CatalogError):
            source.refresh_authorized_catalog(ORIGIN + "/bad", self.cache, enabled=True, transport=transport)
        transport.assert_not_called()

    def test_verified_refresh_and_explicit_import_rollback(self):
        envelope = self.envelope(2)
        transport = Mock(return_value=envelope)
        result = source.refresh_authorized_catalog(ORIGIN, self.cache, enabled=True,
                                                  clock=lambda: NOW, transport=transport)
        transport.assert_called_once_with("catalog.example.com")
        self.assertEqual(result.sequence, 2)
        restarted = CatalogCache(self.path, self.key.public_key())
        self.assertEqual(source.load_authorized_cached_catalog(restarted, enabled=True, now=NOW + 1).sequence, 2)
        for invalid in (self.envelope(1), self.envelope(2, label="changed"), self.envelope(3, key=Ed25519PrivateKey.generate()), b"x" * (MAX_ENVELOPE + 1)):
            with self.assertRaises(CatalogError):
                source.import_authorized_catalog(invalid, restarted, enabled=True, now=NOW + 2)
        self.assertEqual(source.import_authorized_catalog(self.envelope(3), restarted, enabled=True, now=NOW + 2).sequence, 3)

    def test_no_automatic_fallback_and_expiry_checked_after_fetch(self):
        source.import_authorized_catalog(self.envelope(2), self.cache, enabled=True, now=NOW)
        transport = Mock(side_effect=CatalogError("sensitive token must not be echoed"))
        with self.assertRaises(CatalogError) as err:
            source.refresh_authorized_catalog(ORIGIN, self.cache, enabled=True, clock=lambda: NOW + 1, transport=transport)
        self.assertNotIn("sensitive", str(err.exception))
        self.assertEqual(source.load_authorized_cached_catalog(self.cache, enabled=True, now=NOW + 1).sequence, 2)
        with self.assertRaises(CatalogError):
            source.refresh_authorized_catalog(ORIGIN, self.cache, enabled=True, clock=lambda: NOW + 20,
                                              transport=lambda _: self.envelope(3))
        with self.assertRaises(CatalogError):
            source.load_authorized_cached_catalog(self.cache, enabled=True, now=NOW + 20)
        with self.assertRaises(CatalogError):
            source.load_authorized_cached_catalog(self.cache, enabled=False, now=NOW)
        self.assertEqual(source.import_authorized_catalog(self.envelope(3, NOW + 20, NOW + 40),
                                                         self.cache, enabled=True, now=NOW + 20).sequence, 3)

    def test_corrupt_cache_not_recreated_from_source(self):
        state = self.path / STATE_FILE
        state.write_bytes(b"corrupt")
        with self.assertRaises(CatalogError):
            source.refresh_authorized_catalog(ORIGIN, self.cache, enabled=True, clock=lambda: NOW,
                                              transport=lambda _: self.envelope(1))
        self.assertEqual(state.read_bytes(), b"corrupt")


if __name__ == "__main__":
    unittest.main()
