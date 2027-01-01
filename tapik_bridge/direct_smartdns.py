"""Opt-in, standalone Smart DNS planning and resolution for direct clients.

This is an isolated adapter, not a VPN, proxy, TUN route, OS DNS mutator or
automatic provider discovery mechanism. Nothing imports it into client startup.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from .smartdns import SmartDNS, _domain, _public


class DirectSmartDnsDenied(ValueError):
    """Safe to present to an operator; contains no resolver IP or credential."""


@dataclass(frozen=True)
class DirectAccessState:
    """All fields are required from an eventual authoritative client integration.

    Missing/unknown state defaults to denied. A configured provider alone does
    not establish that this direct device/source IP is entitled to use it.
    """
    vpn_active: bool | None = None
    vpn_connecting: bool | None = None
    vpn_disconnecting: bool | None = None
    kill_switch_active: bool | None = None
    leak_protection_active: bool | None = None
    direct_egress_confirmed: bool | None = None
    device_egress_entitlement_confirmed: bool | None = None

    def assert_safe(self):
        if (self.vpn_active is not False or self.vpn_connecting is not False
                or self.vpn_disconnecting is not False or self.kill_switch_active is not False
                or self.leak_protection_active is not False):
            raise DirectSmartDnsDenied("Direct Smart DNS unavailable while VPN or network protection is active or unknown")
        if self.direct_egress_confirmed is not True:
            raise DirectSmartDnsDenied("Confirm the isolated direct connection; it is not a VPN")
        if self.device_egress_entitlement_confirmed is not True:
            raise DirectSmartDnsDenied("Confirm authorization for this device and direct source IP with the provider")


@dataclass(frozen=True)
class DirectDnsResult:
    """Candidate addresses only; an actual connector must enforce TLS and policy."""
    server_name: str
    port: int
    addresses: tuple[str, ...]
    tls_required: bool = True
    source_ip_visible: bool = True


class DirectSmartDNS:
    """Configured domain allowlist and one explicit approved resolver policy."""

    def __init__(self):
        self._resolver: SmartDNS | None = None

    @property
    def enabled(self) -> bool:
        return self._resolver is not None

    @classmethod
    def from_config(cls, config: dict) -> DirectSmartDNS:
        if not isinstance(config, dict):
            raise DirectSmartDnsDenied("Invalid direct Smart DNS configuration")
        item = config.get("direct_smart_dns")
        if item is None:
            return cls()
        if not isinstance(item, dict):
            raise DirectSmartDnsDenied("Invalid direct Smart DNS configuration")
        if item == {"enabled": False} and item["enabled"] is False:
            return cls()
        required = {"enabled", "domains", "servers", "transport",
                    "direct_provider_authorized", "source_ip_visible_acknowledged"}
        if set(item) != required or item["enabled"] is not True:
            raise DirectSmartDnsDenied("Direct Smart DNS must be explicitly enabled with valid scope and transport")
        if item["direct_provider_authorized"] is not True:
            raise DirectSmartDnsDenied("Direct device/source-IP provider authorization required")
        if item["source_ip_visible_acknowledged"] is not True:
            raise DirectSmartDnsDenied("Direct mode is not a VPN; acknowledge that the source IP is visible")
        try:
            policy = {key: item[key] for key in ("domains", "servers", "transport")}
            resolver = SmartDNS.from_config({"smart_dns": policy})
        except (ValueError, TypeError):
            raise DirectSmartDnsDenied("Invalid authorized DNS server, domain scope or transport") from None
        adapter = cls()
        adapter._resolver = resolver
        return adapter

    def _check(self, hostname: str, port: int, state: Callable[[], DirectAccessState]) -> str:
        if not self.enabled:
            raise DirectSmartDnsDenied("Direct Smart DNS is disabled")
        if type(port) is not int or port != 443:
            raise DirectSmartDnsDenied("Only scoped named HTTPS/TCP destinations are supported")
        try:
            host = _domain(hostname)
        except (TypeError, ValueError, UnicodeError):
            raise DirectSmartDnsDenied("A valid DNS hostname is required") from None
        if not self._resolver.matches(host):
            raise DirectSmartDnsDenied("Destination is outside the authorized direct DNS scope")
        try:
            current = state()
        except Exception:
            raise DirectSmartDnsDenied("Direct network state is unknown") from None
        if not isinstance(current, DirectAccessState):
            raise DirectSmartDnsDenied("Direct network state is unknown")
        current.assert_safe()
        return host

    async def resolve(self, hostname: str, *, state: Callable[[], DirectAccessState], port: int = 443) -> DirectDnsResult:
        """Explicit resolution only; no destination connection or ordinary DNS fallback.

        Callers must pass an authoritative state function, not a profile's claims.
        State is checked before DNS and again before returning the candidates.
        The result is not permission to change routes, disable firewall rules,
        or connect after the system's protection state changes.
        """
        host = self._check(hostname, port, state)
        try:
            ips = await self._resolver.resolve(host)
            if not ips or not all(isinstance(ip, str) and _public(ip) for ip in ips):
                raise ValueError("non-public or empty provider result")
        except (OSError, ValueError, TypeError):
            raise DirectSmartDnsDenied("Authorized direct DNS resolution failed; no fallback") from None
        self._check(hostname, port, state)
        return DirectDnsResult(host, port, tuple(dict.fromkeys(ips)))
