"""Phase 6: poison-resistant DNS on the Bridge (bare-IP DoH, poisoned-answer rejection, TCP/53 fallback)
and the DNS settings files for users. Local TLS/TCP servers only."""
import asyncio
import datetime
import ipaddress
import json
import os
import plistlib
import ssl
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from tapik_bridge import dnsconfig, dohresolve  # noqa: E402
from tapik_bridge.diagnose import wire  # noqa: E402


def make_cert(directory, ips):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "doh.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(i)) for i in ips]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = os.path.join(directory, "c.pem"), os.path.join(directory, "k.pem")
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    return cert_path, key_path


def answer(query, ips, rcode=0):
    txid = query[:2]
    qend = 12
    while query[qend]:
        qend += 1 + query[qend]
    question = query[12:qend + 5]
    qtype = struct.unpack("!H", query[qend + 1:qend + 3])[0]
    records = b""
    count = 0
    for ip in ips:
        addr = ipaddress.ip_address(ip)
        if (addr.version == 4) != (qtype == wire.QTYPE_A):
            continue
        records += b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 300, len(addr.packed)) + addr.packed
        count += 1
    return txid + struct.pack("!HHHHH", 0x8180 | rcode, 1, count, 0, 0) + question + records


def qname(query):
    out, off = [], 12
    while query[off]:
        out.append(query[off + 1:off + 1 + query[off]].decode())
        off += 1 + query[off]
    return ".".join(out)


class DohServer:
    """HTTPS POST /dns-query on host:port; `table` maps name -> ips (None = HTTP 500)."""

    def __init__(self, host, table, ctx):
        self.host, self.table, self.ctx = host, table, ctx
        self.queries = []

    async def start(self, port=0):
        self.server = await asyncio.start_server(self.handle, self.host, port, ssl=self.ctx)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def handle(self, reader, writer):
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            length = int([l for l in head.split(b"\r\n") if l.lower().startswith(b"content-length")][0].split(b":")[1])
            query = await reader.readexactly(length)
            name = qname(query)
            self.queries.append(name)
            ips = self.table.get(name, [])
            if ips is None:
                writer.write(b"HTTP/1.1 500 Oops\r\nContent-Length: 0\r\n\r\n")
            else:
                body = answer(query, ips, rcode=3 if name.startswith("nx.") else 0)
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: "
                             + str(len(body)).encode() + b"\r\n\r\n" + body)
            await writer.drain()
        finally:
            writer.close()

    def close(self):
        self.server.close()


class DohResolverTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        cert, key = make_cert(self.tmp.name, ["127.0.0.1", "127.0.0.2"])
        server_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        server_ctx.load_cert_chain(cert, key)
        self.client_ctx = ssl.create_default_context(cafile=cert)
        poisoned = {"blocked.example": ["10.10.34.36"], "ok.example": ["93.184.216.34"], "broken.example": None}
        clean = {"blocked.example": ["104.244.42.1", "2606:4700::1111"], "ok.example": ["93.184.216.34"],
                 "broken.example": ["93.184.216.9"]}
        self.a = await DohServer("127.0.0.1", poisoned, server_ctx).start()
        self.b = await DohServer("127.0.0.2", clean, server_ctx).start(self.a.port)

    async def asyncTearDown(self):
        self.a.close()
        self.b.close()
        self.tmp.cleanup()

    def resolver(self, **kw):
        return dohresolve.DohResolver(["127.0.0.1", "127.0.0.2"], port=self.a.port, ssl_context=self.client_ctx,
                                      timeout=2, **kw)

    async def test_poisoned_answer_is_rejected_and_next_server_used(self):
        r = self.resolver()
        self.assertEqual(await r.resolve("blocked.example"), ["104.244.42.1", "2606:4700::1111"])
        self.assertIn("blocked.example", self.a.queries)
        self.assertEqual(await r.resolve("broken.example", ipv6=False), ["93.184.216.9"])     # HTTP 500 -> next

    async def test_cache_and_ip_passthrough(self):
        r = self.resolver()
        await r.resolve("ok.example")
        before = len(self.a.queries) + len(self.b.queries)
        self.assertEqual(await r.resolve("OK.example."), ["93.184.216.34"])
        self.assertEqual(len(self.a.queries) + len(self.b.queries), before)
        self.assertEqual(await r.resolve("203.0.113.5"), ["203.0.113.5"])

    async def test_nxdomain_and_all_servers_failing(self):
        r = self.resolver()
        with self.assertRaises(dohresolve.ResolveError):
            await r.resolve("nx.example")
        bad = dohresolve.DohResolver(["127.0.0.1"], port=self.a.port, ssl_context=self.client_ctx, timeout=2)
        with self.assertRaises(dohresolve.ResolveError) as ctx:
            await bad.resolve("blocked.example", ipv6=False)
        self.assertIn("poisoned", str(ctx.exception))

    async def test_wrong_certificate_is_refused(self):
        r = dohresolve.DohResolver(["127.0.0.1"], port=self.a.port, timeout=2)   # system CAs only
        with self.assertRaises(dohresolve.ResolveError):
            await r.resolve("ok.example", ipv6=False)

    async def test_tcp53_fallback_only_when_enabled(self):
        async def dns53(reader, writer):
            size = struct.unpack("!H", await reader.readexactly(2))[0]
            body = answer(await reader.readexactly(size), ["93.184.216.53"])
            writer.write(struct.pack("!H", len(body)) + body)
            await writer.drain()
            writer.close()
        tcp = await asyncio.start_server(dns53, "127.0.0.1", 0)
        port = tcp.sockets[0].getsockname()[1]
        try:
            dead = 1        # nothing listens on TCP port 1 for DoH
            off = dohresolve.DohResolver(["127.0.0.1"], port=dead, timeout=1, tcp53_port=port)
            with self.assertRaises(dohresolve.ResolveError):
                await off.resolve("x.example", ipv6=False)
            on = dohresolve.DohResolver(["127.0.0.1"], port=dead, timeout=1, tcp53=True, tcp53_port=port)
            self.assertEqual(await on.resolve("x.example", ipv6=False), ["93.184.216.53"])
        finally:
            tcp.close()

    async def test_bridge_uses_doh_when_configured(self):
        from tapik_bridge.server import BridgeServer
        self.assertIsNone(dohresolve.DohResolver.from_config({}))
        r = dohresolve.DohResolver.from_config({"dns_mode": "doh", "doh_servers": ["9.9.9.9"], "dns_tcp53": True})
        self.assertEqual((r.servers, r.tcp53), (["9.9.9.9"], True))
        bridge = BridgeServer.__new__(BridgeServer)
        bridge.config, bridge.doh = {}, self.resolver()
        self.assertEqual(await bridge._lookup("blocked.example", 443), ["104.244.42.1", "2606:4700::1111"])


class DnsConfigTest(unittest.TestCase):
    def test_stamp_round_trip(self):
        stamp = dnsconfig.doh_stamp("1.1.1.1")
        self.assertTrue(stamp.startswith("sdns://"))
        d = dnsconfig.decode_stamp(stamp)
        self.assertEqual((d["addr"], d["host"], d["path"], d["props"]), ("1.1.1.1", "1.1.1.1", "/dns-query", 7))

    def test_mobileconfig_is_a_valid_plist(self):
        plist = plistlib.loads(dnsconfig.render("mobileconfig", "8.8.8.8").encode())
        dns = plist["PayloadContent"][0]["DNSSettings"]
        self.assertEqual(dns["ServerURL"], "https://8.8.8.8/dns-query")
        self.assertEqual(dns["ServerAddresses"], ["8.8.8.8", "8.8.4.4"])
        self.assertEqual(plist["PayloadContent"][0]["PayloadType"], "com.apple.dnsSettings.managed")

    def test_other_kinds(self):
        self.assertEqual(json.loads(dnsconfig.render("chrome"))["DnsOverHttpsTemplates"], "https://1.1.1.1/dns-query")
        self.assertIn("DNS=1.1.1.1#cloudflare-dns.com 1.0.0.1#cloudflare-dns.com", dnsconfig.render("resolved"))
        self.assertIn("one.one.one.one", dnsconfig.render("android"))
        toml = dnsconfig.render("dnscrypt")
        self.assertEqual(toml.count("sdns://"), 2)
        with self.assertRaises(ValueError):
            dnsconfig.render("chrome", "9.9.9.9")
        with self.assertRaises(ValueError):
            dnsconfig.render("bogus")


if __name__ == "__main__":
    unittest.main()
