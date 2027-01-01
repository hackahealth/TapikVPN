"""Isolated explicit HTTPS direct connector; never launched by normal clients.

Requests a single origin-scoped HTTPS resource via a vetted numeric address.
This does not implement a generic proxy, LAN listener, VPN, OS DNS change,
automatic provider discovery or fallback.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import ssl
from dataclasses import dataclass

from .direct_smartdns import DirectSmartDNS, DirectSmartDnsDenied
from .smartdns import _public

_REQUEST_TIMEOUT = 25
_DIAL_TIMEOUT = 4
_LOCK_TIMEOUT = 3
_MAX_RESPONSE = 256 * 1024
_STATUS = re.compile(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?\r\n")


@dataclass(frozen=True)
class DirectHttpsResponse:
    server_name: str
    status: int
    raw_response: bytes
    truncated: bool
    source_ip_visible: bool = True


class DirectHTTPSConnector:
    """Single bounded GET/HEAD, with an externally coordinated transition lock.

    A future integration must share transition_guard with every protection
    change and emergency shutdown, and derive state from authoritative local
    network managers. This module cannot establish that merely by itself.
    There is no client startup integration.
    """

    def __init__(self, adapter: DirectSmartDNS, *, state, transition_guard: asyncio.Lock):
        if not isinstance(adapter, DirectSmartDNS) or not isinstance(transition_guard, asyncio.Lock) or not callable(state):
            raise DirectSmartDnsDenied("Direct HTTPS requires an authorized DNS adapter and coordinated protection state")
        self._adapter = adapter
        self._state = state
        self._transition_guard = transition_guard

    def _check(self, hostname):
        return self._adapter._check(hostname, 443, self._state)

    @staticmethod
    def _path(path):
        if (not isinstance(path, str) or not path.startswith("/") or path.startswith("//")
                or len(path) > 2048 or "\\" in path or "#" in path
                or any(not 33 <= ord(char) <= 126 for char in path)):
            raise DirectSmartDnsDenied("Only a safe same-origin HTTPS request path is permitted")
        return path

    async def fetch(self, hostname: str, *, path="/", method="GET") -> DirectHttpsResponse:
        """No layout/state mutation, no arbitrary headers, no redirect following."""
        path = self._path(path)
        if method not in ("GET", "HEAD"):
            raise DirectSmartDnsDenied("Only HTTPS GET or HEAD is permitted")
        host = self._check(hostname)
        try:
            await asyncio.wait_for(self._transition_guard.acquire(), _LOCK_TIMEOUT)
        except asyncio.TimeoutError:
            raise DirectSmartDnsDenied("Direct HTTPS blocked by a network state transition") from None
        try:
            self._check(host)
            return await asyncio.wait_for(self._fetch_locked(host, path, method), _REQUEST_TIMEOUT)
        except asyncio.TimeoutError:
            raise DirectSmartDnsDenied("Direct HTTPS timed out; no fallback") from None
        finally:
            self._transition_guard.release()

    async def _fetch_locked(self, host, path, method):
        result = await self._adapter.resolve(host, state=self._state)
        if (result.server_name != host or result.port != 443 or result.tls_required is not True
                or result.source_ip_visible is not True or not result.addresses):
            raise DirectSmartDnsDenied("Direct HTTPS received an invalid target")
        # Revalidate every answer (including those the connector will not try).
        try:
            if not all(isinstance(ip, str) and _public(ip) for ip in result.addresses):
                raise ValueError("non-public address")
        except (ValueError, TypeError):
            raise DirectSmartDnsDenied("Direct HTTPS received a non-public target") from None
        try:
            context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
            if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
                raise ValueError("verification disabled")
            context.set_alpn_protocols(["http/1.1"])
        except (OSError, ValueError, NotImplementedError):
            raise DirectSmartDnsDenied("Direct HTTPS requires certificate, hostname and HTTP/1.1 TLS support") from None
        writer = None
        try:
            for ip in result.addresses[:4]:
                self._check(host)
                numeric = str(ipaddress.ip_address(ip))
                family = socket.AF_INET6 if ":" in numeric else socket.AF_INET
                try:
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(numeric, 443, family=family, flags=socket.AI_NUMERICHOST,
                                                ssl=context, server_hostname=host,
                                                ssl_handshake_timeout=_DIAL_TIMEOUT),
                        _DIAL_TIMEOUT)
                except (OSError, asyncio.TimeoutError):
                    # Retry only another vetted address and before sending a request.
                    continue
                break
            if writer is None:
                raise DirectSmartDnsDenied("Direct HTTPS connection or certificate validation failed; no fallback")
            self._check(host)
            request = (f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n"
                       "Connection: close\r\nAccept-Encoding: identity\r\n\r\n").encode("ascii")
            writer.write(request)
            await writer.drain()
            self._check(host)
            data = bytearray()
            truncated = False
            while len(data) <= _MAX_RESPONSE:
                self._check(host)
                part = await reader.read(min(16384, _MAX_RESPONSE + 1 - len(data)))
                self._check(host)
                if not part:
                    break
                data.extend(part)
                if len(data) > _MAX_RESPONSE:
                    truncated = True
                    del data[_MAX_RESPONSE:]
                    break
            line, separator, _ = bytes(data).partition(b"\r\n")
            match = _STATUS.fullmatch(line + separator) if separator else None
            if match is None:
                raise DirectSmartDnsDenied("Direct HTTPS returned an invalid HTTP response")
            return DirectHttpsResponse(host, int(match.group(1)), bytes(data), truncated)
        except OSError:
            raise DirectSmartDnsDenied("Direct HTTPS request failed; no fallback") from None
        finally:
            if writer is not None:
                # No extra protocol traffic after a denied/changed protection state.
                writer.transport.abort()
