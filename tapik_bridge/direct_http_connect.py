"""Strict, bounded parsing for the optional loopback HTTP CONNECT companion.

Only the CONNECT authority survives parsing. No header, username, password, raw
request, body or URL is stored/forwarded. Scope and TLS SNI authorization remain
the DirectSmartDNSProxy engine's responsibility.
"""
from __future__ import annotations

import base64
import binascii
import hmac
import re

from .egress_policy import EgressDenied
from .tor_resolve import canonical_tor_hostname

MAX_HEADER_BYTES = 8192
_MAX_LINE = 2048
_MAX_FIELDS = 24
_ALLOWED = frozenset({
    b"host", b"proxy-authorization", b"proxy-connection", b"connection",
    b"user-agent", b"accept", b"accept-language", b"accept-encoding",
    b"cache-control", b"pragma",
})
_NAME = re.compile(rb"[A-Za-z0-9-]{1,64}")

HTTP_OK = b"HTTP/1.1 200 Connection Established\r\n\r\n"
HTTP_BAD = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
HTTP_AUTH = (b"HTTP/1.1 407 Proxy Authentication Required\r\n"
             b'Proxy-Authenticate: Basic realm="Tapik scoped local proxy"\r\n'
             b"Content-Length: 0\r\nConnection: close\r\n\r\n")
HTTP_FORBIDDEN = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
HTTP_FAILED = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


class ConnectError(ValueError):
    """Fixed local response only, no supplied text or credentials."""
    def __init__(self, reply=HTTP_BAD):
        super().__init__("Invalid or unauthorized local HTTP CONNECT")
        self.reply = reply


def _host(authority):
    if authority.count(b":") != 1:
        raise ConnectError()
    name, port = authority.split(b":")
    if port != b"443":
        raise ConnectError()
    try:
        return canonical_tor_hostname(name.decode("ascii"))
    except (EgressDenied, UnicodeError):
        raise ConnectError() from None


def parse_connect(header, *, username, password):
    """Return only canonical host for authenticated HTTP/1.1 CONNECT NAME:443.

    Requires exactly one matching Host field and one Basic authorization. Accept
    a small allow-list of standard harmless CONNECT request headers; body framing,
    upgrades, folded/duplicate/unknown headers, URLs, IPs and other methods fail
    closed. This parser has no network side effects.
    """
    if (not isinstance(header, bytes) or len(header) > MAX_HEADER_BYTES
            or not header.endswith(b"\r\n\r\n")):
        raise ConnectError()
    lines = header[:-4].split(b"\r\n")
    if (not 1 <= len(lines) <= _MAX_FIELDS + 1
            or any(not line or len(line) > _MAX_LINE or
                   any(byte < 32 or byte > 126 for byte in line) for line in lines)):
        raise ConnectError()
    request = lines[0].split(b" ")
    if len(request) != 3 or request[0] != b"CONNECT" or request[2] != b"HTTP/1.1":
        raise ConnectError()
    host = _host(request[1])
    fields = {}
    for line in lines[1:]:
        name, sep, value = line.partition(b":")
        name = name.lower()
        if not sep or not _NAME.fullmatch(name) or name not in _ALLOWED or name in fields:
            raise ConnectError()
        value = value.strip(b" ")
        if not value:
            raise ConnectError()
        fields[name] = value
    if fields.get(b"host") is None or _host(fields[b"host"]) != host:
        raise ConnectError()
    for key in (b"connection", b"proxy-connection"):
        if key in fields and fields[key].lower() not in (b"keep-alive", b"close"):
            raise ConnectError()
    auth = fields.get(b"proxy-authorization", b"").split(b" ")
    if len(auth) != 2 or auth[0].lower() != b"basic" or len(auth[1]) > 512:
        raise ConnectError(HTTP_AUTH)
    try:
        supplied = base64.b64decode(auth[1], validate=True)
    except (binascii.Error, ValueError):
        raise ConnectError(HTTP_AUTH) from None
    try:
        expected = (username + ":" + password).encode("ascii")
    except (TypeError, UnicodeError):
        raise ConnectError(HTTP_AUTH) from None
    if not username or not password or not hmac.compare_digest(supplied, expected):
        raise ConnectError(HTTP_AUTH)
    return host
