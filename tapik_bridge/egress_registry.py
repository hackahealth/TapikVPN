"""Strict Bridge config binding for the opt-in named egress laboratory adapter.

Supports only explicitly approved direct or existing loopback SOCKS5/Tor. No
credential-bearing external proxy, automatic runtime provisioning or UDP/GRE.
Production ingress wiring remains separate.
"""
from __future__ import annotations

import asyncio
import ipaddress
import struct
from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping

from .egress_policy import DIRECT, EgressDenied, EgressPolicy, _name
from .tor_resolve import resolve_local_tor

_LOCAL_SOCKS = {"127.0.0.1", "::1"}
_TIMEOUT = 15


@dataclass(frozen=True)
class LocalEndpoint:
    kind: str
    host: str
    port: int
    provider: str = ""


def _port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise EgressDenied("invalid port")
    return value


def _local_endpoint(entry):
    kind = entry.get("type")
    if kind not in ("tor", "socks5"):
        raise EgressDenied("approved egress must use a local SOCKS runtime")
    if entry.get("server") not in _LOCAL_SOCKS:
        raise EgressDenied("approved SOCKS service must use a loopback literal")
    if entry.get("username") or entry.get("password") or entry.get("udp", False) is not False:
        raise EgressDenied("credentials and UDP are unsupported")
    if kind == "tor":
        if entry.get("start") is not False:
            raise EgressDenied("only an already-running local Tor service is supported")
        if set(entry) - {"name", "type", "server", "port", "start"}:
            raise EgressDenied("unsupported local Tor configuration")
    elif (("provider" in entry and entry["provider"] != "openvpn-sidecar") or entry.get("udp") is not False or
          set(entry) - {"name", "type", "server", "port", "username", "password", "udp", "provider"}):
        raise EgressDenied("local SOCKS requires explicit TCP-only configuration")
    return LocalEndpoint(kind, entry["server"], _port(entry.get("port")), entry.get("provider", ""))


class BoundEgressRegistry:
    """Operator policy plus exact local endpoint bindings."""

    def __init__(self, policy, endpoints, tor_domain_routes=()):
        self.policy = policy
        self.endpoints = MappingProxyType(dict(endpoints))
        self.tor_domain_routes = frozenset(tor_domain_routes)

    @classmethod
    def from_bridge_config(cls, config):
        if not isinstance(config, Mapping):
            raise EgressDenied("invalid Bridge config")
        spec = config.get("egress_policy")
        if spec is None and "egress_policy" not in config:
            return None
        if not isinstance(spec, Mapping) or type(spec.get("enabled")) is not bool:
            raise EgressDenied("invalid egress enable flag")
        if spec["enabled"] is False:
            if set(spec) != {"enabled"}:
                raise EgressDenied("disabled policy must not include grants")
            return None
        required = {"enabled", "approved_routes", "users"}
        if not required <= set(spec) <= required | {"tor_domain_routes"}:
            raise EgressDenied("invalid egress policy fields")
        if config.get("upstream_fallback", "block") != "block":
            raise EgressDenied("named egress cannot use the legacy direct fallback")
        approved_list = spec["approved_routes"]
        if not isinstance(approved_list, list) or not approved_list:
            raise EgressDenied("explicit route approval required")
        approved = set(_name(name) for name in approved_list)
        if len(approved) != len(approved_list):
            raise EgressDenied("duplicate approved egress")
        upstreams = config.get("upstreams", [])
        if not isinstance(upstreams, list):
            raise EgressDenied("invalid upstream list")
        declared = {}
        for entry in upstreams:
            if not isinstance(entry, Mapping):
                raise EgressDenied("invalid upstream entry")
            name = _name(entry.get("name"))
            if name == DIRECT or name in declared:
                raise EgressDenied("duplicate or reserved upstream")
            declared[name] = entry
        if not approved <= (set(declared) | {DIRECT}):
            raise EgressDenied("approved egress is not registered")
        endpoints = {n: _local_endpoint(declared[n]) for n in approved if n != DIRECT}
        domain_list = spec.get("tor_domain_routes", [])
        if not isinstance(domain_list, list):
            raise EgressDenied("invalid Tor domain route approvals")
        domain_routes = frozenset(_name(n) for n in domain_list)
        if len(domain_routes) != len(domain_list) or not domain_routes <= {
                name for name, endpoint in endpoints.items() if endpoint.kind == "tor"}:
            raise EgressDenied("Tor domain routes must be approved existing local Tor services")

        entries = config.get("users")
        if not isinstance(entries, list):
            raise EgressDenied("invalid Bridge users")
        registered = {}
        for entry in entries:
            if not isinstance(entry, Mapping):
                raise EgressDenied("invalid Bridge user")
            name = entry.get("name")
            if not isinstance(name, str) or not name or name in registered:
                raise EgressDenied("invalid or duplicate Bridge user")
            registered[name] = entry.get("enabled", True) is True
        policy = EgressPolicy({"users": spec["users"]}, endpoints)
        for name, grant in policy.grants.items():
            if not registered.get(name) or not grant.allowed <= approved:
                raise EgressDenied("account or route is not explicitly approved")
        return cls(policy, endpoints, domain_routes)

    def _current(self, router, name):
        endpoint = self.endpoints.get(name)
        if endpoint is None:
            return None
        runtime = router.get(name)
        if runtime is None or (
            getattr(runtime, "name", None) != name
            or getattr(runtime, "kind", None) != endpoint.kind
            or getattr(runtime, "server", None) != endpoint.host
            or getattr(runtime, "port", None) != endpoint.port
            or getattr(runtime, "protocol", None) != "socks5"
            or getattr(runtime, "username", None) != ""
            or getattr(runtime, "password", None) != ""
            or getattr(runtime, "udp", None) is not False
            or getattr(runtime, "process", None) is not None
            or getattr(runtime, "error", None) != ""
            or runtime.state() != "ready"
        ):
            return None
        return endpoint

    def available(self, router):
        return frozenset(name for name in self.endpoints if self._current(router, name))

    def domain_capable(self, name):
        return name in self.tor_domain_routes

    async def resolve_domain(self, router, authenticated_user, *, requested,
                             hostname, forced_route=None):
        """Resolve through the same named runtime checked by connect.
        Caller checks name/IP route rules and session validity around awaits.
        """
        if not self.domain_capable(requested):
            raise EgressDenied("Tor domain resolution is not approved")
        name = self.policy.select(authenticated_user, requested=requested,
                                  forced_route=forced_route,
                                  available_names=self.available(router))
        endpoint = self._current(router, name)
        if endpoint is None:
            raise EgressDenied("approved Tor resolver unavailable")
        address = await resolve_local_tor(endpoint, hostname)
        if self._current(router, name) != endpoint:
            raise EgressDenied("approved Tor resolver changed")
        return address

    async def connect(self, router, authenticated_user, *, validated_ip, port,
                      requested=None, forced_route=None, transport="tcp",
                      open_direct):
        """Dispatch after the caller's authentication and destination checks.

        Only a caller-validated literal IP is accepted. The caller must prevent
        private-target bypass, preserve accounting, authorize DNS separately,
        and bind open_direct to this same target. No DNS or SNI resolution here.
        """
        if transport != "tcp":
            raise EgressDenied("unsupported egress transport")
        if not isinstance(validated_ip, str) or "%" in validated_ip:
            raise EgressDenied("validated numeric destination required")
        try:
            target = ipaddress.ip_address(validated_ip)
        except ValueError:
            raise EgressDenied("validated numeric destination required") from None
        port = _port(port)
        async def registered(name):
            endpoint = self._current(router, name)
            if endpoint is None:
                raise EgressDenied("approved egress unavailable")
            return await _connect_local(endpoint, target, port)
        return await self.policy.open_tcp(
            authenticated_user, requested=requested, forced_route=forced_route,
            available_names=self.available(router), open_direct=open_direct,
            open_registered=registered)


async def _connect_local(endpoint, target, port):
    """Use a strict no-auth SOCKS5 CONNECT on the approved loopback runtime."""
    if endpoint.host not in _LOCAL_SOCKS:
        raise EgressDenied("approved SOCKS service must use a loopback literal")
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(endpoint.host, endpoint.port), _TIMEOUT)
    try:
        await asyncio.wait_for(_handshake(reader, writer, target, port), _TIMEOUT)
        return reader, writer
    except BaseException:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
        raise


async def _handshake(reader, writer, target, port):
    writer.write(b"\x05\x01\x00")
    await writer.drain()
    if await reader.readexactly(2) != b"\x05\x00":
        raise EgressDenied("local SOCKS service rejected no-auth")
    atyp = b"\x01" if target.version == 4 else b"\x04"
    writer.write(b"\x05\x01\x00" + atyp + target.packed + struct.pack("!H", port))
    await writer.drain()
    version, status, reserved, atyp = await reader.readexactly(4)
    if version != 5 or status != 0 or reserved != 0:
        raise EgressDenied("local SOCKS connect rejected")
    if atyp == 1:
        await reader.readexactly(4)
    elif atyp == 4:
        await reader.readexactly(16)
    elif atyp == 3:
        size = (await reader.readexactly(1))[0]
        if not size:
            raise EgressDenied("invalid local SOCKS reply")
        await reader.readexactly(size)
    else:
        raise EgressDenied("invalid local SOCKS reply")
    await reader.readexactly(2)
