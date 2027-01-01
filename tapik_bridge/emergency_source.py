"""Opt-in, operator-authorized TapikPool signed metadata fetch; never opens routes."""
from __future__ import annotations

import ipaddress
import queue
import re
import socket
import ssl
import threading
import time
import urllib.parse

from .emergency_cache import CatalogCache
from .emergency_pool import CatalogError, MAX_ENVELOPE

CATALOG_PATH = "/tapikpool/catalog.json"
READ_BUDGET = 12.0
MAX_HEADERS = 16 * 1024
MAX_ADDRESSES = 16
_HOST = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z", re.ASCII)
_HEADER = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
_STATUS = re.compile(rb"HTTP/1\.[01] 200(?: [\x20-\x7e]*)?\Z")
# A stuck OS resolver cannot accumulate unbounded daemon threads across requests.
_DNS_SLOT = threading.BoundedSemaphore(1)


def _hostname(host: str) -> str:
    if (type(host) is not str or not _HOST.fullmatch(host)
            or host.rsplit(".", 1)[1].isdigit()
            or host.endswith((".localhost", ".local", ".internal", ".lan", ".home.arpa", ".onion", ".test", ".invalid", ".example"))):
        raise CatalogError("catalog source must be a public DNS hostname")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host
    raise CatalogError("literal IP catalog sources are not permitted")


def _origin(value: str) -> str:
    if type(value) is not str or not value.isascii() or any(c.isspace() or ord(c) < 32 for c in value):
        raise CatalogError("invalid authorized catalog origin")
    try:
        parsed = urllib.parse.urlsplit(value)
        host = parsed.hostname
        if (parsed.scheme.lower() != "https" or not host or parsed.username is not None
                or parsed.password is not None or parsed.port not in (None, 443)
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment
                or parsed.netloc.lower() not in (host, host + ":443")
                or "?" in value or "#" in value):
            raise ValueError("not a bare HTTPS origin")
    except ValueError:
        raise CatalogError("catalog source must be one authorized bare HTTPS origin on port 443") from None
    return _hostname(host)


def _public_address(value: str):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise CatalogError("invalid catalog DNS response") from None
    if (not address.is_global or address.is_multicast or address.is_reserved
            or address.is_loopback or address.is_link_local or address.is_unspecified):
        raise CatalogError("catalog DNS contains a non-public destination")
    # Avoid mapped/translation/tunnel/special addresses. Only ordinary global
    # unicast IPv6 is needed for this narrowly scoped metadata adapter.
    if address.version == 6 and (address not in ipaddress.ip_network("2000::/3")
                                 or address.ipv4_mapped or address.sixtofour or address.teredo
                                 or address.is_site_local):
        raise CatalogError("catalog DNS contains an unsupported IPv6 destination")
    return address


def _remaining(deadline, clock=time.monotonic):
    rest = deadline - clock()
    if rest <= 0:
        raise CatalogError("catalog source timed out")
    return rest


def _resolve(host, deadline, resolver=socket.getaddrinfo):
    """Bound caller wait and concurrent OS resolver usage; resolve once, pin numeric addresses."""
    if not _DNS_SLOT.acquire(timeout=_remaining(deadline)):
        raise CatalogError("catalog resolver unavailable")
    result = queue.Queue(maxsize=1)

    def work():
        try:
            result.put((True, resolver(host, 443, socket.AF_UNSPEC, socket.SOCK_STREAM, socket.IPPROTO_TCP)))
        except Exception:
            result.put((False, None))
        finally:
            _DNS_SLOT.release()

    try:
        threading.Thread(target=work, daemon=True).start()
    except Exception:
        _DNS_SLOT.release()
        raise CatalogError("catalog resolver unavailable") from None
    try:
        ok, records = result.get(timeout=_remaining(deadline))
    except queue.Empty:
        raise CatalogError("catalog resolver timed out") from None
    if not ok or not records:
        raise CatalogError("catalog resolver failed")
    addresses = []
    # Validate every returned address before any connection; mixed public/private
    # answers are rejected entirely, not tried in resolver order.
    for family, sock_type, proto, _, sockaddr in records:
        if family not in (socket.AF_INET, socket.AF_INET6) or sock_type != socket.SOCK_STREAM:
            raise CatalogError("invalid catalog DNS response")
        address = _public_address(sockaddr[0])
        if (address.version == 4) != (family == socket.AF_INET):
            raise CatalogError("catalog DNS address family mismatch")
        if family == socket.AF_INET6 and (len(sockaddr) != 4 or sockaddr[2] or sockaddr[3]):
            raise CatalogError("catalog DNS returned scoped IPv6")
        item = (family, str(address))
        if item not in addresses:
            addresses.append(item)
        if len(addresses) > MAX_ADDRESSES:
            raise CatalogError("catalog resolver returned too many destinations")
    return addresses


def _recv(stream, size, deadline, clock=time.monotonic):
    stream.settimeout(_remaining(deadline, clock))
    chunk = stream.recv(size)
    _remaining(deadline, clock)
    return chunk


def _read_response(stream, deadline, clock=time.monotonic):
    # Narrow HTTP response contract: bounded headers, status 200, one explicit
    # length, JSON, no redirects/chunking/cookies/auth or transparent compression.
    buffer = bytearray()
    while b"\r\n\r\n" not in buffer:
        chunk = _recv(stream, min(4096, MAX_HEADERS + 1 - len(buffer)), deadline, clock)
        if not chunk:
            raise CatalogError("truncated catalog response headers")
        buffer.extend(chunk)
        if len(buffer) > MAX_HEADERS and b"\r\n\r\n" not in buffer[:MAX_HEADERS]:
            raise CatalogError("catalog response headers too large")
    raw, body = bytes(buffer).split(b"\r\n\r\n", 1)
    if len(raw) + 4 > MAX_HEADERS:
        raise CatalogError("catalog response headers too large")
    lines = raw.split(b"\r\n")
    if not lines or not _STATUS.fullmatch(lines[0]):
        raise CatalogError("catalog source did not return HTTP 200")
    headers = {}
    for line in lines[1:]:
        key, sep, value = line.partition(b":")
        key = key.lower()
        if (not sep or not _HEADER.fullmatch(key) or key in headers
                or any(c < 32 and c != 9 or c > 126 for c in value)):
            raise CatalogError("invalid or duplicate catalog response header")
        headers[key] = value.strip()
    if b"transfer-encoding" in headers or headers.get(b"content-encoding", b"identity").lower() != b"identity":
        raise CatalogError("unsupported catalog response encoding")
    if b"location" in headers:
        raise CatalogError("catalog response redirects are not accepted")
    content_type = headers.get(b"content-type", b"").lower()
    if content_type not in (b"application/json", b"application/json; charset=utf-8", b"application/json;charset=utf-8"):
        raise CatalogError("catalog response is not UTF-8 JSON")
    length = headers.get(b"content-length", b"")
    if not re.fullmatch(rb"[1-9][0-9]{0,5}", length):
        raise CatalogError("invalid or missing catalog response length")
    size = int(length)
    if size > MAX_ENVELOPE or len(body) > size:
        raise CatalogError("catalog response exceeds declared size limit")
    data = bytearray(body)
    while len(data) < size:
        chunk = _recv(stream, min(8192, size - len(data)), deadline, clock)
        if not chunk:
            raise CatalogError("truncated catalog response body")
        data.extend(chunk)
    return bytes(data)


def _https_catalog(host: str) -> bytes:
    """Connect only to validated numeric destinations, TLS hostname-verified, no proxies."""
    host = _hostname(host)
    deadline = time.monotonic() + READ_BUDGET
    addresses = _resolve(host, deadline)
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    # No protocol negotiation beyond this deliberately strict HTTP/1.x reader.
    context.set_alpn_protocols(["http/1.1"])
    request = (f"GET {CATALOG_PATH} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\n"
               "Accept-Encoding: identity\r\nConnection: close\r\nUser-Agent: TapikPool-metadata\r\n\r\n").encode("ascii")
    for family, ip in addresses:
        try:
            # _resolve already verified every record; numeric connect prevents a second DNS lookup.
            with socket.socket(family, socket.SOCK_STREAM, socket.IPPROTO_TCP) as raw:
                raw.settimeout(_remaining(deadline))
                raw.connect((ip, 443) if family == socket.AF_INET else (ip, 443, 0, 0))
                raw.settimeout(_remaining(deadline))
                with context.wrap_socket(raw, server_hostname=host) as stream:
                    stream.settimeout(_remaining(deadline))
                    stream.sendall(request)
                    return _read_response(stream, deadline)
        except CatalogError:
            # A protocol rejection is terminal, not permission to try a different URL.
            raise
        except (OSError, ssl.SSLError):
            # No URLs, response bodies, IPs, credentials or provider details in errors.
            _remaining(deadline)
    raise CatalogError("authorized catalog HTTPS request failed")


def _enabled(enabled):
    if enabled is not True:
        raise CatalogError("catalog retrieval/import requires explicit opt-in")


def refresh_authorized_catalog(origin: str, cache: CatalogCache, *, enabled: bool,
                               clock=lambda: int(time.time()), transport=None):
    """Fetch signed metadata from ONE explicitly configured HTTPS origin and accept into cache.

    The injectable transport is a test seam, not a production plugin. It receives a
    validated DNS hostname only. Signature, protocol, expiry and rollback checks
    always run through the enrolled POSIX CatalogCache. No fallback or route selection.
    """
    _enabled(enabled)
    host = _origin(origin)
    if not isinstance(cache, CatalogCache):
        raise CatalogError("verified catalog cache required")
    try:
        envelope = (transport if transport is not None else _https_catalog)(host)
    except CatalogError:
        # Only our fixed production diagnostics may be surfaced; custom transport
        # exception messages could contain secrets or untrusted data.
        if transport is not None:
            raise CatalogError("catalog transport failed") from None
        raise
    except Exception:
        raise CatalogError("catalog transport failed") from None
    # Reassess trusted time *after* the response, not before a long transfer.
    return import_authorized_catalog(envelope, cache, enabled=True, now=clock())


def import_authorized_catalog(envelope: bytes, cache: CatalogCache, *, enabled: bool, now: int):
    """Explicit offline import of the same signed metadata, never a rollback bypass."""
    _enabled(enabled)
    if not isinstance(cache, CatalogCache):
        raise CatalogError("verified catalog cache required")
    if type(envelope) is not bytes or not 0 < len(envelope) <= MAX_ENVELOPE:
        raise CatalogError("invalid catalog envelope size or type")
    return cache.accept(envelope, now=now)


def load_authorized_cached_catalog(cache: CatalogCache, *, enabled: bool, now: int):
    """Explicit offline use; never invoked automatically after a failed refresh."""
    _enabled(enabled)
    if not isinstance(cache, CatalogCache):
        raise CatalogError("verified catalog cache required")
    return cache.load(now=now)
