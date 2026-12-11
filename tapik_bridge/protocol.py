"""Wire format shared by the bridge client and server.

Transport: every proxied TCP connection is one WebSocket connection, normally
inside TLS, so traffic looks like ordinary HTTPS/WebSocket and can also be
placed behind a CDN that forwards WebSockets.

    client -> server : GET <path> HTTP/1.1 + WebSocket upgrade headers
                       Cookie: sid=<auth token>
    server -> client : 101 Switching Protocols  (only when the token is valid;
                       anything else gets an ordinary web server 404 page or is
                       forwarded to a fallback web site)
    client -> server : WS binary message: CMD(1) [ADDRESS if CMD=CONNECT]
    server -> client : WS binary message: STATUS(1) [UTF-8 JSON info]
    CONNECT: WS binary frames in both directions then carry the raw TCP stream.
    UDP:     every WS message is one datagram, ADDRESS + DATA; the client sends
             the destination address, the server answers with the source address.
    PING:    optional UTF-8 JSON after CMD: {"client": platform, "version": "x.y.z"};
             the reply JSON has account info, "server_version" and "updates".
    MUX:     every proxied connection inside this one WebSocket (see mux.py).
    UPDATE:  UTF-8 platform name after CMD ("windows" or "android"); the reply JSON
             describes the file (version, size, sha256, filename), then the file
             follows as WS binary messages and the server closes the connection.

Auth token (base64url, no padding):
    VERSION(1) TIME(8) NONCE(16) ULEN(1) USERNAME MAC(32)
    MAC = HMAC-SHA256(password, b"TPKB2" + everything before MAC)
The password is never sent; TIME and NONCE stop replayed tokens.

ADDRESS uses the SOCKS5 encoding:
    ATYP(1) + (IPv4(4) | LEN(1) DOMAIN | IPv6(16)) + PORT(2, big-endian)
"""

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import os
import socket
import struct
import time

AUTH_VERSION = 2
AUTH_LABEL = b"TPKB2"
NONCE_SIZE = 16
MAC_SIZE = 32
TIME_WINDOW = 300          # accepted clock difference between client and server, seconds
AUTH_COOKIE = "sid"
WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

CMD_CONNECT = 1
CMD_PING = 2
CMD_UDP = 3
CMD_UPDATE = 4
CMD_MUX = 5      # one connection, many streams: see mux.py

ST_OK = 0
ST_FORBIDDEN = 2
ST_CONNECT_FAILED = 3
ST_BAD_REQUEST = 4
ST_DISABLED = 5
ST_EXPIRED = 6
ST_QUOTA = 7
ST_TOO_MANY = 8
ST_TOO_MANY_DEVICES = 9
ST_DEVICE_BLOCKED = 10

STATUS_TEXT = {
    ST_OK: "OK",
    ST_FORBIDDEN: "destination not allowed by the bridge server",
    ST_CONNECT_FAILED: "bridge server could not reach the destination",
    ST_BAD_REQUEST: "bad request",
    ST_DISABLED: "account is disabled",
    ST_EXPIRED: "account has expired",
    ST_QUOTA: "traffic quota is used up",
    ST_TOO_MANY: "too many simultaneous connections for this account",
    ST_TOO_MANY_DEVICES: "this account is already in use on the maximum number of devices",
    ST_DEVICE_BLOCKED: "this device is blocked for this account",
}

ATYP_IPV4 = 1
ATYP_DOMAIN = 3
ATYP_IPV6 = 4

CHUNK = 32 * 1024
MAX_FRAME = 1 << 20
MAX_DATAGRAM = 65535


def parse_version(text):
    """'1.2.3' -> (1, 2, 3); anything unparsable -> ()."""
    parts = []
    for piece in str(text or "").strip().lstrip("vV").split("."):
        digits = "".join(ch for ch in piece if ch.isdigit())
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts)


def update_state(updates, platform, current_version):
    """Return (latest_version, mandatory) when a newer client is published, else None."""
    entry = (updates or {}).get(platform) or {}
    latest = entry.get("version")
    current = parse_version(current_version)
    if not latest or parse_version(latest) <= current:
        return None
    minimum = parse_version(entry.get("min_version"))
    return latest, bool(minimum) and current < minimum


class BridgeError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class LimitReached(Exception):
    """Raised by relay hooks to end a connection (quota used up, account blocked)."""


# ---------------------------------------------------------------- auth token
def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def make_token(username: str, password: str, now=None) -> str:
    user = username.encode("utf-8")
    if not 0 < len(user) < 256:
        raise ValueError("username must be 1-255 bytes")
    body = (
        bytes([AUTH_VERSION]) + struct.pack("!Q", int(now if now is not None else time.time()))
        + os.urandom(NONCE_SIZE) + bytes([len(user)]) + user
    )
    mac = hmac.new(password.encode("utf-8"), AUTH_LABEL + body, hashlib.sha256).digest()
    return _b64e(body + mac)


def parse_token(token: str):
    """Return (username, timestamp, nonce, body, mac) or None if malformed."""
    try:
        raw = _b64d(token)
    except (ValueError, TypeError):
        return None
    if len(raw) < 1 + 8 + NONCE_SIZE + 1 + 1 + MAC_SIZE or raw[0] != AUTH_VERSION:
        return None
    ulen = raw[1 + 8 + NONCE_SIZE]
    body_len = 1 + 8 + NONCE_SIZE + 1 + ulen
    if len(raw) != body_len + MAC_SIZE:
        return None
    body, mac = raw[:body_len], raw[body_len:]
    timestamp = struct.unpack("!Q", raw[1:9])[0]
    nonce = raw[9:9 + NONCE_SIZE]
    try:
        username = raw[body_len - ulen:body_len].decode("utf-8")
    except UnicodeDecodeError:
        return None
    return username, timestamp, nonce, body, mac


def check_mac(password: str, body: bytes, mac: bytes) -> bool:
    expected = hmac.new(password.encode("utf-8"), AUTH_LABEL + body, hashlib.sha256).digest()
    return hmac.compare_digest(expected, mac)


def ws_accept(key: str) -> str:
    return base64.b64encode(hashlib.sha1(key.encode("ascii") + WS_GUID).digest()).decode("ascii")


# ---------------------------------------------------------------- addresses
def encode_address(host: str, port: int) -> bytes:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raw = host.encode("idna")
        if not 0 < len(raw) < 256:
            raise BridgeError(f"invalid host name: {host!r}")
        head = bytes([ATYP_DOMAIN, len(raw)]) + raw
    else:
        head = bytes([ATYP_IPV4 if ip.version == 4 else ATYP_IPV6]) + ip.packed
    return head + struct.pack("!H", port)


def decode_address(data: bytes, offset=0):
    """Parse an ADDRESS from bytes; returns (host, port, next_offset)."""
    try:
        atyp = data[offset]
        offset += 1
        if atyp == ATYP_IPV4:
            host = socket.inet_ntop(socket.AF_INET, data[offset:offset + 4])
            offset += 4
        elif atyp == ATYP_IPV6:
            host = socket.inet_ntop(socket.AF_INET6, data[offset:offset + 16])
            offset += 16
        elif atyp == ATYP_DOMAIN:
            length = data[offset]
            host = data[offset + 1:offset + 1 + length].decode("idna")
            if len(host) == 0 or offset + 1 + length > len(data):
                raise ValueError
            offset += 1 + length
        else:
            raise ValueError
        port = struct.unpack("!H", data[offset:offset + 2])[0]
        return host, port, offset + 2
    except (IndexError, ValueError, struct.error, UnicodeError, OSError):
        raise BridgeError("invalid address", ST_BAD_REQUEST)


async def read_socks_address(reader: asyncio.StreamReader):
    atyp = await reader.readexactly(1)
    if atyp[0] == ATYP_IPV4:
        rest = await reader.readexactly(4 + 2)
    elif atyp[0] == ATYP_IPV6:
        rest = await reader.readexactly(16 + 2)
    elif atyp[0] == ATYP_DOMAIN:
        length = await reader.readexactly(1)
        rest = length + await reader.readexactly(length[0] + 2)
    else:
        raise BridgeError(f"unsupported address type {atyp[0]}", ST_BAD_REQUEST)
    host, port, _ = decode_address(atyp + rest)
    return host, port


def fingerprint(der_cert: bytes) -> str:
    digest = hashlib.sha256(der_cert).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


# ---------------------------------------------------------------- HTTP head
async def read_http_head(reader: asyncio.StreamReader, limit=16384, initial=b""):
    """Read up to and including the blank line. Returns raw bytes or None."""
    data = initial
    while b"\r\n\r\n" not in data:
        chunk = await reader.read(4096)
        if not chunk:
            return None
        data += chunk
        if len(data) > limit:
            return None
    return data


def parse_http_head(raw: bytes):
    """Return (start_line_parts, headers_dict_lowercase, extra_bytes_after_head)."""
    head, _, extra = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    headers = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers[name.strip().lower()] = value.strip()
    return parts, headers, extra


def parse_cookies(value: str):
    cookies = {}
    for item in value.split(";"):
        name, sep, val = item.strip().partition("=")
        if sep:
            cookies[name] = val
    return cookies


# ---------------------------------------------------------------- streams
def close_writer(writer):
    if writer is None:
        return
    try:
        writer.close()
    except Exception:
        pass


def _mask(data: bytes, key: bytes) -> bytes:
    n = len(data)
    if not n:
        return data
    pad = (key * (n // 4 + 1))[:n]
    return (int.from_bytes(data, "little") ^ int.from_bytes(pad, "little")).to_bytes(n, "little")


class TCPStream:
    def __init__(self, reader, writer, initial=b""):
        self.reader = reader
        self.writer = writer
        self._initial = initial

    async def read(self) -> bytes:
        if self._initial:
            data, self._initial = self._initial, b""
            return data
        return await self.reader.read(CHUNK)

    async def write(self, data: bytes):
        self.writer.write(data)
        await self.writer.drain()

    def close(self):
        close_writer(self.writer)


class WSStream:
    """Minimal RFC 6455 binary stream. Clients mask frames, servers do not."""

    def __init__(self, reader, writer, is_client, initial=b""):
        self.reader = reader
        self.writer = writer
        self.is_client = is_client
        self._buffer = initial
        self._closed = False

    async def _readexactly(self, n):
        if self._buffer:
            if len(self._buffer) >= n:
                data, self._buffer = self._buffer[:n], self._buffer[n:]
                return data
            data, self._buffer = self._buffer, b""
            return data + await self.reader.readexactly(n - len(data))
        return await self.reader.readexactly(n)

    def _frame(self, opcode, payload):
        length = len(payload)
        head = bytes([0x80 | opcode])
        mask_bit = 0x80 if self.is_client else 0
        if length < 126:
            head += bytes([mask_bit | length])
        elif length < 65536:
            head += bytes([mask_bit | 126]) + struct.pack("!H", length)
        else:
            head += bytes([mask_bit | 127]) + struct.pack("!Q", length)
        if self.is_client:
            key = os.urandom(4)
            return head + key + _mask(payload, key)
        return head + payload

    async def _data_frame(self):
        """Next data frame as (fin, payload); None when the peer closed. Handles control frames."""
        while True:
            try:
                b0, b1 = await self._readexactly(2)
            except asyncio.IncompleteReadError:
                return None
            opcode = b0 & 0x0F
            length = b1 & 0x7F
            if length == 126:
                length = struct.unpack("!H", await self._readexactly(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", await self._readexactly(8))[0]
            if length > MAX_FRAME:
                raise BridgeError("WebSocket frame too large", ST_BAD_REQUEST)
            key = await self._readexactly(4) if b1 & 0x80 else None
            payload = await self._readexactly(length) if length else b""
            if key:
                payload = _mask(payload, key)
            if opcode == 0x8:
                self._send_close()
                return None
            if opcode == 0x9:
                self.writer.write(self._frame(0xA, payload[:125]))
                continue
            if opcode == 0xA:
                continue
            if opcode in (0x0, 0x1, 0x2):
                return bool(b0 & 0x80), payload
            raise BridgeError(f"unexpected WebSocket opcode {opcode}", ST_BAD_REQUEST)

    async def read(self) -> bytes:
        """Stream mode: next chunk of payload, or b"" when the peer closed."""
        while True:
            frame = await self._data_frame()
            if frame is None:
                return b""
            if frame[1]:
                return frame[1]

    async def read_message(self):
        """Message mode: one complete message, or None when the peer closed."""
        parts = []
        size = 0
        while True:
            frame = await self._data_frame()
            if frame is None:
                return None
            fin, payload = frame
            parts.append(payload)
            size += len(payload)
            if size > MAX_FRAME:
                raise BridgeError("WebSocket message too large", ST_BAD_REQUEST)
            if fin:
                return b"".join(parts)

    async def write_message(self, data: bytes):
        self.writer.write(self._frame(0x2, data))
        await self.writer.drain()

    async def write(self, data: bytes):
        for i in range(0, len(data), CHUNK):
            self.writer.write(self._frame(0x2, data[i:i + CHUNK]))
        await self.writer.drain()

    def _send_close(self):
        if not self._closed:
            self._closed = True
            try:
                self.writer.write(self._frame(0x8, b"\x03\xe8"))
            except Exception:
                pass

    def close(self):
        self._send_close()
        close_writer(self.writer)


# ---------------------------------------------------------------- relay / limits
async def _pipe(src, dst, hook=None):
    try:
        while True:
            data = await src.read()
            if not data:
                break
            if hook:
                await hook(len(data))
            await dst.write(data)
    except (OSError, asyncio.IncompleteReadError, ConnectionError, BridgeError, LimitReached):
        pass


async def relay(a, b, hook_a_to_b=None, hook_b_to_a=None):
    """Copy data both ways until either side ends, then close both streams."""
    tasks = [
        asyncio.ensure_future(_pipe(a, b, hook_a_to_b)),
        asyncio.ensure_future(_pipe(b, a, hook_b_to_a)),
    ]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        a.close()
        b.close()
        await asyncio.gather(*tasks, return_exceptions=True)


class RateLimiter:
    """Shared by all connections of one user and direction.

    Virtual-time scheduler: every call books the next free slot on the line, so
    concurrent connections (and devices) share the speed fairly, first come first
    served, instead of one big download starving everything else."""

    def __init__(self, bytes_per_second=0):
        self.set_rate(bytes_per_second)

    def set_rate(self, bytes_per_second):
        self.rate = max(0, int(bytes_per_second))
        self.burst = max(self.rate // 4, 64 * 1024)
        self.next_free = time.monotonic()

    async def consume(self, n):
        if not self.rate:
            return
        now = time.monotonic()
        # unused time (up to one burst) can be spent at once
        start = max(self.next_free, now - self.burst / self.rate)
        self.next_free = start + n / self.rate
        delay = self.next_free - now
        if delay > 0:
            await asyncio.sleep(delay)
