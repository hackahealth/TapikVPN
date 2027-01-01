"""Bounded Tor remote hostname resolution (SOCKS5 RESOLVE 0xF0).

Tor specification: https://spec.torproject.org/socks-extensions.html#name-lookup
One numeric reply from the operator's existing loopback Tor SOCKS service.
No system resolver, credentials, discovery, or fallback.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re

from .egress_policy import EgressDenied

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_SPECIAL = {"localhost", "local", "internal", "onion", "exit", "arpa",
            "invalid", "test", "example", "lan", "home"}
_TIMEOUT = 15
_IPV4_SPECIAL = tuple(ipaddress.ip_network(n) for n in ("192.0.0.0/24", "192.88.99.0/24"))
_IPV6_UNICAST = ipaddress.ip_network("2000::/3")
# Conservative exclusions even on Python releases with older IANA tables.
_IPV6_SPECIAL = tuple(ipaddress.ip_network(n) for n in
                      ("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"))


def canonical_tor_hostname(value):
    """A conservative public ASCII hostname; no alternate Tor address syntax."""
    if not isinstance(value, str) or not value.isascii():
        raise EgressDenied("unsupported Tor hostname")
    name = value.lower()
    if name.endswith("."):
        name = name[:-1]
    labels = name.split(".")
    if (len(name) > 253 or len(labels) < 2 or not labels[-1][:1].isalpha()
            or labels[-1] in _SPECIAL
            or any(not _LABEL.fullmatch(label) or label.startswith("xn--") for label in labels)):
        raise EgressDenied("unsupported Tor hostname")
    return name


def public_tor_address(value):
    """Only public unicast, not embedded, private, mapped or special IPs."""
    if not isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        raise EgressDenied("invalid Tor resolution address")
    if (not value.is_global or value.is_private or value.is_reserved or value.is_multicast
            or value.is_link_local or value.is_loopback or value.is_unspecified):
        raise EgressDenied("Tor resolution did not return a public unicast address")
    if value.version == 4 and any(value in network for network in _IPV4_SPECIAL):
        raise EgressDenied("Tor resolution did not return a public unicast address")
    if value.version == 6 and (
            value not in _IPV6_UNICAST or value.ipv4_mapped is not None
            or value.sixtofour is not None or value.teredo is not None
            or any(value in network for network in _IPV6_SPECIAL)):
        raise EgressDenied("Tor resolution did not return a public unicast address")
    return value


async def resolve_local_tor(endpoint, hostname):
    """Resolve one canonical domain through an exact operator-approved endpoint."""
    name = canonical_tor_hostname(hostname).encode("ascii")
    if (endpoint.kind != "tor" or endpoint.host not in ("127.0.0.1", "::1")
            or type(endpoint.port) is not int or not 1 <= endpoint.port <= 65535):
        raise EgressDenied("Tor resolver must be an approved loopback service")

    async def request():
        reader, writer = await asyncio.open_connection(endpoint.host, endpoint.port)
        try:
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            if await reader.readexactly(2) != b"\x05\x00":
                raise EgressDenied("local Tor rejected no-auth")
            # RESOLVE with ATYP=DOMAIN and no destination port.
            writer.write(b"\x05\xf0\x00\x03" + bytes([len(name)]) + name + b"\x00\x00")
            await writer.drain()
            version, status, reserved, atyp = await reader.readexactly(4)
            if version != 5 or reserved != 0 or status != 0:
                raise EgressDenied("Tor resolution failed")
            if atyp == 1:
                address = ipaddress.IPv4Address(await reader.readexactly(4))
            elif atyp == 4:
                address = ipaddress.IPv6Address(await reader.readexactly(16))
            else:
                raise EgressDenied("Tor resolution did not return a numeric address")
            await reader.readexactly(2)  # BND.PORT is not an application destination.
            return public_tor_address(address)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    try:
        return await asyncio.wait_for(request(), _TIMEOUT)
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
        raise EgressDenied("Tor resolution unavailable") from None
