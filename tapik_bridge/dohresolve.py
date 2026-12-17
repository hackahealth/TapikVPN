"""Poison-resistant name resolution for the Bridge (roadmap phase 6.1).

With "dns_mode": "doh" the Bridge resolves destination names through DNS over HTTPS to bare IP
addresses (no name to block or poison), tries the next server when one fails, and drops answers
that point to sinkholes, private or reserved addresses. Plain DNS over TCP/53 is a last resort only
when "dns_tcp53": true. Useful when the Bridge itself sits on a filtered network.

    "dns_mode": "doh",
    "doh_servers": ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"],
    "dns_tcp53": false

Wire format shared with the doctor (diagnose/wire.py, ported from FilterNet, MIT).
"""

import asyncio
import ipaddress
import logging
import os
import ssl
import struct
import time

from .diagnose import wire

log = logging.getLogger("tapik-bridge")

DEFAULT_SERVERS = ("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4")
SINKHOLE_PREFIXES = ("10.10.34.",)
MIN_TTL, MAX_TTL, NEG_TTL = 60, 3600, 30


class ResolveError(OSError):
    pass


def bogus(ip, sinkholes=SINKHOLE_PREFIXES):
    """True for answers a poisoning resolver typically returns (sinkhole, private, reserved)."""
    if ip.startswith(tuple(sinkholes)):
        return True
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return (a.is_private or a.is_loopback or a.is_unspecified or a.is_reserved or a.is_link_local
            or a.is_multicast)


def _parse_answer(data, txid, sinkholes):
    r = wire.parse_dns_reply(data, txid)
    if not r["ok"]:
        raise ResolveError("bad DNS answer")
    if r["rcode"] == 3:
        return [], r["ttl"]                                      # NXDOMAIN: a real answer
    if r["rcode"]:
        raise ResolveError(f"DNS rcode {r['rcode']}")
    ips = [ip for ip in r["ips"]]
    bad = [ip for ip in ips if bogus(ip, sinkholes)]
    if bad:
        raise ResolveError("poisoned answer " + ", ".join(bad))
    return ips, r["ttl"]


class DohResolver:
    def __init__(self, servers=DEFAULT_SERVERS, tcp53=False, timeout=4.0, port=443, ssl_context=None,
                 sinkholes=SINKHOLE_PREFIXES, tcp53_port=53):
        self.servers = [s for s in servers if s]
        self.tcp53 = tcp53
        self.timeout = timeout
        self.port = port
        self.tcp53_port = tcp53_port
        self.ssl_context = ssl_context or ssl.create_default_context()
        self.sinkholes = tuple(sinkholes)
        self.cache = {}
        self.good = 0                       # index of the last server that answered

    @classmethod
    def from_config(cls, cfg):
        if str(cfg.get("dns_mode", "system")).lower() != "doh":
            return None
        servers = [str(s) for s in cfg.get("doh_servers") or DEFAULT_SERVERS]
        return cls(servers, tcp53=bool(cfg.get("dns_tcp53", False)))

    async def _doh(self, server, query, txid):
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(server, self.port, ssl=self.ssl_context, server_hostname=server), self.timeout)
        try:
            host = server if ":" not in server else f"[{server}]"
            writer.write((f"POST /dns-query HTTP/1.1\r\nHost: {host}\r\nUser-Agent: tapik-bridge\r\n"
                          "Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n"
                          f"Content-Length: {len(query)}\r\nConnection: close\r\n\r\n").encode() + query)
            await writer.drain()
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), self.timeout)
            status = head.split(b"\r\n", 1)[0].split()
            if len(status) < 2 or status[1] != b"200":
                raise ResolveError(f"DoH HTTP {status[1:2]}")
            length = None
            chunked = False
            for line in head.split(b"\r\n")[1:]:
                name, _, value = line.partition(b":")
                if name.strip().lower() == b"content-length":
                    length = int(value.strip())
                elif name.strip().lower() == b"transfer-encoding" and b"chunked" in value.lower():
                    chunked = True
            if chunked:
                body = b""
                while True:
                    size = int((await asyncio.wait_for(reader.readline(), self.timeout)).split(b";")[0].strip(), 16)
                    if size == 0:
                        break
                    body += await asyncio.wait_for(reader.readexactly(size + 2), self.timeout)
                    body = body[:-2]
            elif length is not None:
                body = await asyncio.wait_for(reader.readexactly(length), self.timeout)
            else:
                body = await asyncio.wait_for(reader.read(65535), self.timeout)
            return _parse_answer(body, txid, self.sinkholes)
        finally:
            writer.close()

    async def _tcp53(self, server, query, txid):
        reader, writer = await asyncio.wait_for(asyncio.open_connection(server, self.tcp53_port), self.timeout)
        try:
            writer.write(struct.pack("!H", len(query)) + query)
            await writer.drain()
            size = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), self.timeout))[0]
            return _parse_answer(await asyncio.wait_for(reader.readexactly(size), self.timeout), txid, self.sinkholes)
        finally:
            writer.close()

    async def _query(self, name, qtype):
        errors = []
        order = self.servers[self.good:] + self.servers[:self.good]
        for transport in ("doh", "tcp53") if self.tcp53 else ("doh",):
            for server in order:
                txid = struct.unpack("!H", os.urandom(2))[0]
                query = wire.build_dns_query(name, qtype, txid)
                try:
                    if transport == "doh":
                        result = await self._doh(server, query, txid)
                    else:
                        result = await self._tcp53(server, query, txid)
                    self.good = self.servers.index(server)
                    return result
                except (OSError, ssl.SSLError, asyncio.TimeoutError, asyncio.IncompleteReadError, ValueError) as error:
                    errors.append(f"{transport} {server}: {error.__class__.__name__} {error}".strip())
        raise ResolveError("; ".join(errors[-4:]) or "no DoH server")

    async def resolve(self, name, ipv6=True):
        """Addresses for `name` (A first, then AAAA); raises ResolveError when every server failed."""
        name = name.rstrip(".").lower()
        try:
            ipaddress.ip_address(name)
            return [name]
        except ValueError:
            pass
        now = time.monotonic()
        hit = self.cache.get(name)
        if hit and hit[0] > now:
            if not hit[1]:
                raise ResolveError(f"{name}: no address")
            return list(hit[1])
        ips, ttl = await self._query(name, wire.QTYPE_A)
        if ipv6:
            try:
                more, ttl6 = await self._query(name, wire.QTYPE_AAAA)
                ips += more
                ttl = min(ttl or MAX_TTL, ttl6 or MAX_TTL)
            except ResolveError:
                pass
        ttl = NEG_TTL if not ips else min(MAX_TTL, max(MIN_TTL, ttl or MIN_TTL))
        if len(self.cache) > 4096:
            self.cache.clear()
        self.cache[name] = (now + ttl, tuple(ips))
        if not ips:
            raise ResolveError(f"{name}: no address")
        return ips
