"""Optional, scoped Smart DNS for administrator-approved direct TCP destinations.

DNS over UDP/53 or TCP/53 is not authenticated or encrypted. No system resolver changes,
provider discovery, or fallback to system DNS. Destination TLS remains end-to-end.
"""
import asyncio
import ipaddress
import re
import socket
import struct

from .diagnose import wire

DNS_PORT = 53
DNS_TIMEOUT = 3

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


def _domain(value):
    if not isinstance(value, str) or value != value.strip():
        raise ValueError("invalid Smart DNS domain")
    value = value.removesuffix(".")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        raise ValueError("Smart DNS requires names, not IP literals")
    value = value.encode("idna").decode("ascii").lower()
    labels = value.split(".")
    if len(value) > 253 or len(labels) < 2 or not all(_LABEL.fullmatch(x) for x in labels):
        raise ValueError("invalid Smart DNS domain")
    return value


def _public(value):
    addr = ipaddress.ip_address(value)
    return (addr.is_global and not addr.is_multicast and not addr.is_reserved
            and not getattr(addr, "sixtofour", None) and not getattr(addr, "teredo", None)
            and not getattr(addr, "scope_id", None) and not getattr(addr, "ipv4_mapped", None))


def _name(data, pos):
    labels = []
    end = None
    seen = set()
    while True:
        if pos >= len(data) or pos in seen or len(seen) > 128:
            raise ValueError("invalid DNS name")
        seen.add(pos)
        length = data[pos]
        if length == 0:
            return ".".join(labels).lower(), end if end is not None else pos + 1
        if length & 0xc0 == 0xc0:
            if pos + 1 >= len(data):
                raise ValueError("short DNS pointer")
            target = ((length & 0x3f) << 8) | data[pos + 1]
            if target >= pos:
                raise ValueError("forward DNS pointer")
            if end is None:
                end = pos + 2
            pos = target
        else:
            if length > 63 or pos + 1 + length > len(data):
                raise ValueError("short DNS label")
            labels.append(data[pos+1:pos+1+length].decode("ascii"))
            if sum(len(x) + 1 for x in labels) > 254:
                raise ValueError("oversize DNS name")
            pos += length + 1


def _question(data, query, host, qtype):
    if len(data) < 12:
        raise ValueError("short DNS answer")
    ident, flags, questions, answers, _, _ = struct.unpack_from("!6H", data)
    if (ident != int.from_bytes(query[:2], "big") or not flags & 0x8000
            or flags & 0x7800 or flags & 15 or questions != 1 or answers > 128):
        raise ValueError("invalid DNS reply")
    name, pos = _name(data, 12)
    if name != host or data[pos:pos+4] != struct.pack("!HH", qtype, 1):
        raise ValueError("DNS question mismatch")
    return flags, answers, pos + 4


def _answer(data, query, host, qtype):
    flags, answers, pos = _question(data, query, host, qtype)
    if flags & 0x0200:
        raise ValueError("truncated DNS reply")
    aliases = {}
    records = {}
    for _ in range(answers):
        owner, pos = _name(data, pos)
        typ, cls, _, size = struct.unpack_from("!HHIH", data, pos)
        pos += 10
        end = pos + size
        if end > len(data):
            raise ValueError("short DNS record")
        if cls == 1 and typ == 5:
            target, name_end = _name(data, pos)
            if name_end != end or (owner in aliases and aliases[owner] != target):
                raise ValueError("invalid CNAME")
            aliases[owner] = target
        elif cls == 1 and typ == qtype:
            expected = 4 if qtype == wire.QTYPE_A else 16
            if size != expected:
                raise ValueError("invalid address length")
            address = str(ipaddress.ip_address(data[pos:end]))
            if not _public(address):
                raise ValueError("non-public DNS address")
            records.setdefault(owner, []).append(address)
        pos = end
    seen = set()
    while host in aliases:
        if host in seen or host in records:
            raise ValueError("ambiguous or cyclic CNAME")
        seen.add(host)
        host = aliases[host]
    return list(dict.fromkeys(records.get(host, [])))


class SmartDNS:
    def __init__(self, domains, servers, transport="tcp", default_mode=None, provider=None):
        if provider not in (None, "shecan"):
            raise ValueError("unsupported Smart DNS provider label")
        self.provider = provider
        if default_mode is not None and (type(default_mode) is not str or default_mode not in ("on", "off")):
            raise ValueError("smart_dns default_mode must be on or off")
        self.domains = tuple(domains)
        self.servers = tuple(servers)
        self.transport = transport
        self.default_mode = default_mode  # None preserves pre-policy legacy inheritance

    @property
    def inherited_mode(self):
        return "on" if self.default_mode is None else self.default_mode

    @property
    def policy_key(self):
        return (self.domains, self.servers, self.transport, self.default_mode, self.provider)

    @classmethod
    def from_config(cls, config):
        policy = config.get("smart_dns")
        if policy is None:
            return None
        if (not isinstance(policy, dict) or not {"domains", "servers"} <= set(policy)
                or set(policy) - {"domains", "servers", "transport", "default_mode", "provider"}):
            raise ValueError("smart_dns requires domains and servers; optional transport and default_mode")
        if "default_mode" in policy and (type(policy["default_mode"]) is not str or policy["default_mode"] not in ("on", "off")):
            raise ValueError("smart_dns default_mode must be on or off")
        transport = policy.get("transport", "tcp")
        if transport not in ("tcp", "udp"):
            raise ValueError("smart_dns transport must be tcp or udp")
        domains, servers = policy["domains"], policy["servers"]
        if (not isinstance(domains, list) or not 1 <= len(domains) <= 128
                or not isinstance(servers, list) or not 1 <= len(servers) <= 4):
            raise ValueError("smart_dns requires 1-128 domains and 1-4 resolver IPs")
        domains = tuple(dict.fromkeys(_domain(d) for d in domains))
        if not all(isinstance(s, str) and _public(s) for s in servers):
            raise ValueError("smart_dns resolvers must be public numeric IPs")
        return cls(domains, tuple(dict.fromkeys(str(ipaddress.ip_address(s)) for s in servers)), transport, policy.get("default_mode"), policy.get("provider"))

    def matches(self, host):
        try:
            host = _domain(host)
        except (ValueError, UnicodeError):
            return False
        return any(host == domain or host.endswith("." + domain) for domain in self.domains)

    async def _tcp(self, server, query):
        reader, writer = await asyncio.open_connection(server, DNS_PORT)
        try:
            writer.write(struct.pack("!H", len(query)) + query)
            await writer.drain()
            count = int.from_bytes(await reader.readexactly(2), "big")
            return await reader.readexactly(count)
        finally:
            writer.close()

    async def _udp(self, server, query, host, kind):
        loop = asyncio.get_running_loop()
        result = loop.create_future()
        remote_ip = ipaddress.ip_address(server)

        class Reply(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                if result.done():
                    return
                # Also verify the reported address/port; connected UDP sockets
                # are already restricted to the configured remote peer.
                try:
                    if addr[1] != DNS_PORT or ipaddress.ip_address(addr[0]) != remote_ip:
                        return
                    _question(data, query, host, kind)
                except (ValueError, struct.error):
                    return
                result.set_result(data)

            def error_received(self, error):
                if not result.done():
                    result.set_exception(error)

        family = socket.AF_INET6 if remote_ip.version == 6 else socket.AF_INET
        transport, _ = await loop.create_datagram_endpoint(Reply, remote_addr=(server, DNS_PORT), family=family)
        try:
            transport.sendto(query)
            return await result
        finally:
            transport.close()

    async def _query(self, server, host, kind):
        query = wire.build_dns_query(host, kind)
        if self.transport == "udp":
            response = await self._udp(server, query, host, kind)
            flags, _, _ = _question(response, query, host, kind)
            if flags & 0x0200:
                # Retry only a matching, truncated response and only the same
                # explicitly configured server, within the original time budget.
                response = await self._tcp(server, query)
        else:
            response = await self._tcp(server, query)
        return _answer(response, query, host, kind)

    async def resolve(self, host):
        host = _domain(host)
        if not self.matches(host):
            raise OSError("destination outside Smart DNS policy")
        for server in self.servers:
            async def ask(kind):
                try:
                    return await asyncio.wait_for(self._query(server, host, kind), DNS_TIMEOUT)
                except (OSError, ValueError, asyncio.TimeoutError, asyncio.IncompleteReadError, struct.error):
                    return []
            a, aaaa = await asyncio.gather(ask(wire.QTYPE_A), ask(wire.QTYPE_AAAA))
            if a or aaaa:
                return a + aaaa
        raise OSError("Smart DNS resolution failed; no default fallback")
