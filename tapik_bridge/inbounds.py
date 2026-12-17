"""Standard proxy protocols accepted by the bridge, next to its own protocol.

Every protocol uses the same users, passwords, ports, speed limits, quotas,
expiry, device limits and usage accounting as the native Tapik protocol.

    VLESS   on the TLS port, raw (TLS + VLESS) or WebSocket (TLS + WS + VLESS)
    Trojan  on the TLS port, raw or WebSocket
    SOCKS5  on the plain "proxy_ports" (username/password required)
    HTTP    CONNECT / plain HTTP proxy, on "proxy_ports" and, inside TLS
            (an "HTTPS proxy"), on the TLS port

VLESS and Trojan carry TCP and UDP (VLESS: plain UDP and XUDP / mux.cool as
used by Xray clients) and sing-box multiplexing (sing-mux with smux), so a
sing-box client keeps every connection inside one TLS connection.

User credentials for third-party apps (see user_links()):
    VLESS UUID      "uuid" of the user, or uuid5(NAMESPACE, "name:password")
    Trojan password "name:password" (the plain password works too when unique)
    SOCKS/HTTP      user name and password
"""

import asyncio
import base64
import hashlib
import logging
import os
import random
import socket
import struct
import time
import urllib.parse
import uuid as uuidlib

from .protocol import (
    CHUNK, ST_OK, BridgeError, LimitReached, TCPStream, close_writer, decode_address, encode_address, relay,
)

INTERNAL_PORT = 0   # the WireGuard process's internal SOCKS5 port (see wireguard.py)
ENGINE_PORT = -1    # the Reality/Hysteria2 engine's internal SOCKS5 port (see engine.py)
log = logging.getLogger("tapik_bridge.inbounds")

NAMESPACE = uuidlib.UUID("6f0c1e4a-7d2b-4c39-9a51-2b8e3f6d9a10")
SINGMUX_HOST = "sp.mux.sing-box.arpa"
MUXCOOL_HOST = "v1.mux.cool"
HANDSHAKE_TIMEOUT = 20
UDP_IDLE = 180


def user_uuid(name, password, explicit=""):
    if explicit:
        try:
            return uuidlib.UUID(str(explicit))
        except ValueError:
            pass
    return uuidlib.uuid5(NAMESPACE, f"{name}:{password}")


def trojan_key(text):
    return hashlib.sha224(text.encode("utf-8")).hexdigest().encode("ascii")


# ---------------------------------------------------------------- byte streams
class Conn:
    """Buffered byte stream over a TCPStream or WSStream (read()/write()/close())."""

    def __init__(self, stream, initial=b""):
        self.stream = stream
        self.buffer = bytearray(initial)
        self.closed = False

    async def _fill(self):
        data = await self.stream.read()
        if not data:
            raise asyncio.IncompleteReadError(bytes(self.buffer), None)
        self.buffer += data

    async def readexactly(self, n):
        while len(self.buffer) < n:
            await self._fill()
        data = bytes(self.buffer[:n])
        del self.buffer[:n]
        return data

    async def readline(self, limit=1024):
        while b"\r\n" not in self.buffer:
            if len(self.buffer) > limit:
                raise BridgeError("line too long")
            await self._fill()
        i = self.buffer.index(b"\r\n")
        line = bytes(self.buffer[:i])
        del self.buffer[:i + 2]
        return line

    async def read(self):
        if self.buffer:
            data = bytes(self.buffer)
            self.buffer.clear()
            return data
        try:
            return await self.stream.read()
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            return b""

    async def write(self, data):
        await self.stream.write(data)

    def close(self):
        self.closed = True
        self.stream.close()


class PrefixStream:
    """Writes `prefix` before the first data written (VLESS / sing-mux responses)."""

    def __init__(self, conn, prefix):
        self.conn = conn
        self.prefix = prefix

    async def read(self):
        return await self.conn.read()

    async def write(self, data):
        if self.prefix is not None:
            data, self.prefix = self.prefix + data, None
        await self.conn.write(data)

    async def flush(self):
        if self.prefix is not None:
            await self.write(b"")

    def close(self):
        self.conn.close()


class PaddingConn:
    """sing-mux padding: the first 16 reads and writes carry a random padding."""

    FIRST = 16

    def __init__(self, conn):
        self.conn = conn
        self.reads = 0
        self.writes = 0
        self.pending = bytearray()

    async def read(self):
        if self.pending:
            data = bytes(self.pending)
            self.pending.clear()
            return data
        if self.reads < self.FIRST:
            self.reads += 1
            size, pad = struct.unpack("!HH", await self.conn.readexactly(4))
            data = await self.conn.readexactly(size)
            await self.conn.readexactly(pad)
            return data
        return await self.conn.read()

    async def readexactly(self, n):
        while len(self.pending) < n:
            chunk = await self.read() if not self.pending else None
            if chunk is None:
                saved = bytes(self.pending)
                self.pending.clear()
                chunk = saved + await self.read()
                self.pending += chunk
                continue
            if not chunk:
                raise asyncio.IncompleteReadError(bytes(self.pending), n)
            self.pending += chunk
        data = bytes(self.pending[:n])
        del self.pending[:n]
        return data

    async def write(self, data):
        if self.writes < self.FIRST:
            self.writes += 1
            pad = random.randint(0, 255)
            data = struct.pack("!HH", len(data), pad) + data + os.urandom(pad)
        await self.conn.write(data)

    def close(self):
        self.conn.close()


# ---------------------------------------------------------------- address formats
def read_vless_address(data, offset):
    """VLESS / VMess: PORT(2) + TYPE (1 IPv4, 2 domain, 3 IPv6) + address."""
    port = struct.unpack("!H", data[offset:offset + 2])[0]
    atyp = data[offset + 2]
    offset += 3
    if atyp == 1:
        host = socket.inet_ntop(socket.AF_INET, data[offset:offset + 4])
        offset += 4
    elif atyp == 3:
        host = socket.inet_ntop(socket.AF_INET6, data[offset:offset + 16])
        offset += 16
    elif atyp == 2:
        n = data[offset]
        host = data[offset + 1:offset + 1 + n].decode("idna")
        offset += 1 + n
    else:
        raise BridgeError("bad VLESS address type")
    return host, port, offset


def vless_address(host, port):
    socks = encode_address(host, port)  # ATYP + ADDR + PORT (SOCKS)
    atyp = {1: 1, 3: 2, 4: 3}[socks[0]]
    return socks[-2:] + bytes([atyp]) + socks[1:-2]


async def read_vless_address_stream(conn):
    head = await conn.readexactly(3)
    if head[2] == 1:
        rest = await conn.readexactly(4)
    elif head[2] == 3:
        rest = await conn.readexactly(16)
    elif head[2] == 2:
        n = await conn.readexactly(1)
        rest = n + await conn.readexactly(n[0])
    else:
        raise BridgeError("bad VLESS address type")
    host, port, _ = read_vless_address(head + rest, 0)
    return host, port


async def read_socks_address(conn):
    atyp = await conn.readexactly(1)
    if atyp[0] == 1:
        rest = await conn.readexactly(6)
    elif atyp[0] == 4:
        rest = await conn.readexactly(18)
    elif atyp[0] == 3:
        n = await conn.readexactly(1)
        rest = n + await conn.readexactly(n[0] + 2)
    else:
        raise BridgeError("bad address type")
    host, port, _ = decode_address(atyp + rest)
    return host, port


# ---------------------------------------------------------------- UDP adapters
class PacketChannel:
    """Looks like the WebSocket the server's UDP relay expects: one message =
    ADDRESS + DATA. Subclasses convert from / to each protocol's framing."""

    def __init__(self, conn):
        self.conn = conn

    def close(self):
        self.conn.close()


class FixedPacketChannel(PacketChannel):
    """LENGTH(2) + DATA packets to one destination (VLESS UDP, sing-mux UDP)."""

    def __init__(self, conn, host, port, out=None):
        super().__init__(conn)
        self.address = encode_address(host, port)
        self.out = out or conn

    async def read_message(self):
        try:
            n = struct.unpack("!H", await self.conn.readexactly(2))[0]
            return self.address + await self.conn.readexactly(n)
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            return None

    async def write_message(self, message):
        _, _, offset = decode_address(message)
        data = message[offset:]
        await self.out.write(struct.pack("!H", len(data)) + data)


class AddrPacketChannel(PacketChannel):
    """SOCKS ADDRESS + LENGTH(2) + DATA packets (sing-mux UDP with addresses)."""

    def __init__(self, conn, out=None):
        super().__init__(conn)
        self.out = out or conn

    async def read_message(self):
        try:
            host, port = await read_socks_address(self.conn)
            n = struct.unpack("!H", await self.conn.readexactly(2))[0]
            return encode_address(host, port) + await self.conn.readexactly(n)
        except (asyncio.IncompleteReadError, ConnectionError, OSError, BridgeError):
            return None

    async def write_message(self, message):
        _, _, offset = decode_address(message)
        await self.out.write(message[:offset] + struct.pack("!H", len(message) - offset) + message[offset:])


class TrojanPacketChannel(PacketChannel):
    """Trojan UDP: SOCKS ADDRESS + LENGTH(2) + CRLF + DATA."""

    async def read_message(self):
        try:
            host, port = await read_socks_address(self.conn)
            n = struct.unpack("!H", await self.conn.readexactly(2))[0]
            await self.conn.readexactly(2)
            return encode_address(host, port) + await self.conn.readexactly(n)
        except (asyncio.IncompleteReadError, ConnectionError, OSError, BridgeError):
            return None

    async def write_message(self, message):
        _, _, offset = decode_address(message)
        await self.conn.write(message[:offset] + struct.pack("!H", len(message) - offset) + b"\r\n" + message[offset:])


class QueueChannel(PacketChannel):
    """Packets handed over by a multiplexer (mux.cool / XUDP)."""

    def __init__(self, send):
        self.queue = asyncio.Queue(maxsize=512)
        self.send = send
        self.closed = False

    async def read_message(self):
        if self.closed:
            return None
        message = await self.queue.get()
        return message

    def feed(self, message):
        try:
            self.queue.put_nowait(message)
        except asyncio.QueueFull:
            pass

    async def write_message(self, message):
        if not self.closed:
            await self.send(message)

    def close(self):
        if not self.closed:
            self.closed = True
            self.feed(None)


class QueueStream:
    """TCP stream handed over by a multiplexer: read() from a queue, write() through a callback."""

    def __init__(self, send, close_cb):
        self.queue = asyncio.Queue()
        self.send = send
        self.close_cb = close_cb
        self.closed = False
        self.remote_closed = False

    def feed(self, data):
        self.queue.put_nowait(data)

    async def read(self):
        if self.remote_closed and self.queue.empty():
            return b""
        data = await self.queue.get()
        if not data:
            self.remote_closed = True
            return b""
        return data

    async def write(self, data):
        if not self.closed:
            await self.send(data)

    def close(self):
        if not self.closed:
            self.closed = True
            self.close_cb()
        self.remote_closed = True
        self.queue.put_nowait(b"")


# ---------------------------------------------------------------- handler
class ProxyContext:
    """One authenticated client connection: user, session (device), accounting."""

    def __init__(self, server, user, session, client_ip, protocol):
        self.server = server
        self.user = user
        self.session = session
        self.ip = client_ip
        self.protocol = protocol

    def up(self, n):
        return self.server._account(self.user, n, self.user.speed_up, self.session)

    def down(self, n):
        return self.server._account(self.user, n, self.user.speed_down, self.session)

    def check(self):
        user = self.user
        if self.server.users.get(user.name) is not user:
            raise BridgeError("user removed")
        status = user.block_status()
        if status is not None:
            raise BridgeError("account blocked", status)
        if user.max_connections and len(user.streams) > user.max_connections:
            raise BridgeError("too many connections")

    async def tcp(self, client, host, port, on_connected=None):
        """Connect to host:port and relay `client` (read/write/close) both ways."""
        self.check()
        if host == SINGMUX_HOST:
            await SingMux(self, client).run()
            return
        client, target, host, replied = await self.server.open_route(self.user, host, port, client, on_connected)
        if on_connected is not None and not replied:
            await on_connected()
        log.debug("[%s] %s (%s) -> %s:%d", self.ip, self.user.name, self.protocol, host, port)
        self.user.streams.add(client)
        try:
            await relay(client, target,
                        hook_a_to_b=lambda n: self.server._account(self.user, n, self.user.speed_up, self.session, host),
                        hook_b_to_a=lambda n: self.server._account(self.user, n, self.user.speed_down, self.session, host))
        finally:
            self.user.streams.discard(client)

    async def udp(self, channel):
        self.check()
        self.user.streams.add(channel)
        try:
            await self.server._relay_udp(channel, self.user, self.ip, self.session)
        finally:
            self.user.streams.discard(channel)


class SingMux:
    """sing-box multiplex (sing-mux) server, smux protocol version 1."""

    SYN, FIN, PSH, NOP = 0, 1, 2, 3

    def __init__(self, ctx, conn):
        self.ctx = ctx
        self.conn = conn if isinstance(conn, Conn) else Conn(conn)
        self.io = self.conn
        self.streams = {}
        self.write_lock = asyncio.Lock()
        self.tasks = set()
        self.version = 1

    async def send(self, cmd, sid, data=b""):
        async with self.write_lock:
            if not data:
                await self.io.write(struct.pack("<BBHI", self.version, cmd, 0, sid))
                return
            for i in range(0, len(data), 32768):
                part = data[i:i + 32768]
                await self.io.write(struct.pack("<BBHI", self.version, cmd, len(part), sid) + part)

    async def run(self):
        version, protocol = await self.conn.readexactly(2)
        padding = False
        if version == 1:
            padding = (await self.conn.readexactly(1))[0] != 0
            if padding:
                n = struct.unpack("!H", await self.conn.readexactly(2))[0]
                await self.conn.readexactly(n)
        elif version != 0:
            raise BridgeError("unknown sing-mux version")
        if protocol != 0:
            raise BridgeError("only the smux multiplex protocol is supported (set \"protocol\": \"smux\")")
        if padding:
            self.io = PaddingConn(self.conn)
        try:
            while True:
                head = await self.io.readexactly(8)
                ver, cmd, length, sid = struct.unpack("<BBHI", head)
                self.version = ver
                data = await self.io.readexactly(length) if length else b""
                if cmd == self.SYN:
                    if sid not in self.streams:
                        stream = QueueStream(lambda d, s=sid: self.send(self.PSH, s, d),
                                             lambda s=sid: self._local_close(s))
                        self.streams[sid] = stream
                        task = asyncio.ensure_future(self._stream(sid, stream))
                        self.tasks.add(task)
                        task.add_done_callback(self.tasks.discard)
                elif cmd == self.PSH:
                    stream = self.streams.get(sid)
                    if stream is not None and data:
                        stream.feed(data)
                elif cmd == self.FIN:
                    stream = self.streams.pop(sid, None)
                    if stream is not None:
                        stream.remote_closed_pending = True
                        stream.feed(b"")
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            for stream in list(self.streams.values()):
                stream.close()
            for task in list(self.tasks):
                task.cancel()
            await asyncio.gather(*self.tasks, return_exceptions=True)
            self.conn.close()

    def _local_close(self, sid):
        if self.streams.pop(sid, None) is not None or True:
            task = asyncio.ensure_future(self._send_fin(sid))
            self.tasks.add(task)
            task.add_done_callback(self.tasks.discard)

    async def _send_fin(self, sid):
        try:
            await self.send(self.FIN, sid)
        except (ConnectionError, OSError, RuntimeError):
            pass

    async def _stream(self, sid, stream):
        conn = Conn(stream)
        try:
            flags = struct.unpack("!H", await conn.readexactly(2))[0]
            host, port = await read_socks_address(conn)
            out = PrefixStream(conn, b"\x00")  # status: success, before the first data
            if flags & 1:  # UDP
                await out.flush()
                channel = AddrPacketChannel(conn, out) if flags & 2 else FixedPacketChannel(conn, host, port, out)
                await self.ctx.udp(channel)
            else:
                await self.ctx.tcp(out, host, port, on_connected=out.flush)
        except BridgeError as error:
            try:
                message = str(error).encode("utf-8")[:120]
                await stream.write(b"\x01" + bytes([len(message)]) + message)
            except (ConnectionError, OSError):
                pass
        except (asyncio.IncompleteReadError, ConnectionError, OSError, LimitReached):
            pass
        finally:
            stream.close()


class MuxCool:
    """mux.cool / XUDP server (VLESS command 3), as used by Xray / v2rayNG clients."""

    NEW, KEEP, END, KEEPALIVE = 1, 2, 3, 4

    def __init__(self, ctx, conn, out):
        self.ctx = ctx
        self.conn = conn
        self.out = out
        self.write_lock = asyncio.Lock()
        self.subs = {}
        self.tasks = set()

    async def frame(self, sid, status, data=None, network=None, host=None, port=None):
        meta = struct.pack("!HBB", sid, status, 1 if data is not None else 0)
        if network is not None:
            meta += bytes([network]) + vless_address(host, port)
        packet = struct.pack("!H", len(meta)) + meta
        if data is not None:
            packet += struct.pack("!H", len(data)) + data
        async with self.write_lock:
            await self.out.write(packet)

    async def run(self):
        try:
            while True:
                length = struct.unpack("!H", await self.conn.readexactly(2))[0]
                meta = await self.conn.readexactly(length)
                sid, status, option = struct.unpack("!HBB", meta[:4])
                network = host = port = None
                if length > 4:
                    network = meta[4]
                    host, port, _ = read_vless_address(meta, 5)
                data = None
                if option & 1:
                    n = struct.unpack("!H", await self.conn.readexactly(2))[0]
                    data = await self.conn.readexactly(n)
                if status == self.NEW:
                    self._open(sid, network, host, port)
                    if data:
                        self._feed(sid, data, host, port)
                elif status == self.KEEP:
                    if data:
                        self._feed(sid, data, host, port)
                elif status == self.END:
                    sub = self.subs.pop(sid, None)
                    if sub is not None:
                        sub[1].close()
        except (asyncio.IncompleteReadError, ConnectionError, OSError, BridgeError, IndexError, struct.error):
            pass
        finally:
            for kind, sub in list(self.subs.values()):
                sub.close()
            for task in list(self.tasks):
                task.cancel()
            await asyncio.gather(*self.tasks, return_exceptions=True)
            self.out.close()

    def _spawn(self, coro):
        task = asyncio.ensure_future(coro)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    def _open(self, sid, network, host, port):
        if network == 2:
            async def send(message, sid=sid):
                h, p, offset = decode_address(message)
                await self.frame(sid, self.KEEP, message[offset:], 2, h, p)
            channel = QueueChannel(send)
            channel.default = encode_address(host, port)
            self.subs[sid] = ("udp", channel)
            self._spawn(self._run_udp(sid, channel))
        else:
            stream = QueueStream(lambda d, s=sid: self.frame(s, self.KEEP, d), lambda s=sid: self._end(s))
            self.subs[sid] = ("tcp", stream)
            self._spawn(self._run_tcp(sid, stream, host, port))

    def _feed(self, sid, data, host, port):
        sub = self.subs.get(sid)
        if sub is None:
            return
        kind, target = sub
        if kind == "udp":
            address = encode_address(host, port) if host is not None else target.default
            target.feed(address + data)
        else:
            target.feed(data)

    def _end(self, sid):
        if self.subs.pop(sid, None) is not None:
            self._spawn(self._send_end(sid))

    async def _send_end(self, sid):
        try:
            await self.frame(sid, self.END)
        except (ConnectionError, OSError):
            pass

    async def _run_tcp(self, sid, stream, host, port):
        try:
            await self.ctx.tcp(stream, host, port)
        except (BridgeError, ConnectionError, OSError, LimitReached):
            pass
        finally:
            stream.close()

    async def _run_udp(self, sid, channel):
        try:
            await self.ctx.udp(channel)
        except (BridgeError, ConnectionError, OSError, LimitReached):
            pass
        finally:
            self._end(sid)


class Inbounds:
    """Detects and serves VLESS, Trojan, SOCKS5 and HTTP proxy connections."""

    def __init__(self, server):
        self.server = server
        self.vless = {}
        self.trojan = {}

    # ------------------------------------------------------------ users
    def enabled(self, name):
        protocols = self.server.config.get("protocols") or {}
        return bool(protocols.get(name, True))

    def rebuild(self, users, entries):
        self.vless.clear()
        self.trojan.clear()
        counts = {}
        for entry in entries:
            name = str(entry.get("name", "")).strip()
            if name not in users:
                continue
            password = str(entry.get("password", ""))
            self.vless[user_uuid(name, password, entry.get("uuid", "")).bytes] = name
            self.trojan[trojan_key(f"{name}:{password}")] = name
            counts[password] = counts.get(password, 0) + 1
        for entry in entries:
            name = str(entry.get("name", "")).strip()
            password = str(entry.get("password", ""))
            if name in users and counts.get(password) == 1:
                self.trojan.setdefault(trojan_key(password), name)

    def transports(self, name):
        """What a native client needs to use VLESS / Trojan on this bridge (sent after login)."""
        cfg = self.server.config
        uuid = next((str(uuidlib.UUID(bytes=k)) for k, v in self.vless.items() if v == name), "")
        return {"ws_path": cfg.get("ws_path") or "/tapik", "cert_name": cfg.get("cert_name") or "",
                "vless": self.enabled("vless"), "trojan": self.enabled("trojan"), "uuid": uuid,
                "proxy_ports": list(self.server.proxy_ports()),
                "wireguard": self.server.wireguard.client_info(name)}

    def _user(self, name, port):
        user = self.server.users.get(name) if name else None
        if user is None:
            return None
        if user.ports and port not in user.ports:
            return None
        return user

    def check_password(self, name, password, port):
        user = self._user(name, port)
        if user is None or not password or user.password != password:
            return None
        return user

    # ------------------------------------------------------------ detection
    @staticmethod
    def looks_vless(data):
        return len(data) >= 18 and data[0] == 0

    @staticmethod
    def looks_trojan(data):
        if len(data) < 58 or data[56:58] != b"\r\n":
            return False
        try:
            int(data[:56], 16)
        except ValueError:
            return False
        return True

    async def protocol_prefix(self, stream, initial):
        """Retain fragmented bytes until protocol detection is possible, including HTTP."""
        async def collect():
            data = initial
            while data:
                if data[0] == 0 and self.enabled("vless"):
                    needed = 18
                elif self.enabled("trojan") and all(c in b"0123456789abcdefABCDEF" for c in data[:56]):
                    needed = 58
                else:
                    return data
                if len(data) >= needed:
                    return data
                chunk = await stream.read()
                if not chunk:
                    return data
                data += chunk
            return data
        return await asyncio.wait_for(collect(), HANDSHAKE_TIMEOUT)

    async def serve_tls_stream(self, stream, initial, client_ip, port):
        """Raw protocol right after TLS (or after a WebSocket upgrade). True if handled."""
        if self.enabled("vless") and self.looks_vless(initial):
            await self.vless_conn(Conn(stream, initial), client_ip, port)
            return True
        if self.enabled("trojan") and self.looks_trojan(initial):
            await self.trojan_conn(Conn(stream, initial), client_ip, port)
            return True
        return False

    async def _session(self, user, client_ip, port, protocol):
        session, status = self.server.proxy_session(user, client_ip, port, protocol)
        if session is None:
            log.warning("[%s port %d] %s (%s): refused: %s", client_ip, port, user.name, protocol, status)
            raise BridgeError(f"refused: {status}")
        return session

    # ------------------------------------------------------------ VLESS
    async def vless_conn(self, conn, client_ip, port):
        head = await asyncio.wait_for(conn.readexactly(18), HANDSHAKE_TIMEOUT)
        name = self.vless.get(head[1:17])
        user = self._user(name, port)
        if user is None:
            log.warning("[%s port %d] VLESS: unknown UUID", client_ip, port)
            conn.close()
            return
        addons = await conn.readexactly(head[17]) if head[17] else b""
        cmd = (await conn.readexactly(1))[0]
        host = dport = None
        if cmd != 3:
            host, dport = await read_vless_address_stream(conn)
        session = await self._session(user, client_ip, port, "vless")
        ctx = ProxyContext(self.server, user, session, client_ip, "vless")
        out = PrefixStream(conn, b"\x00\x00")  # version 0, no addons
        try:
            if cmd == 1:
                await ctx.tcp(out, host, dport, on_connected=out.flush)
            elif cmd == 2:
                await out.flush()
                await ctx.udp(FixedPacketChannel(conn, host, dport, out))
            elif cmd == 3:
                await out.flush()
                await MuxCool(ctx, conn, out).run()
        except (BridgeError, LimitReached) as error:
            log.info("[%s] %s (vless): %s", client_ip, user.name, error)
        finally:
            conn.close()
            self.server.release_session(session)

    # ------------------------------------------------------------ Trojan
    async def trojan_conn(self, conn, client_ip, port):
        line = await asyncio.wait_for(conn.readline(), HANDSHAKE_TIMEOUT)
        name = self.trojan.get(line[:56].lower())
        user = self._user(name, port)
        if user is None:
            log.warning("[%s port %d] Trojan: wrong password", client_ip, port)
            conn.close()
            return
        cmd = (await conn.readexactly(1))[0]
        host, dport = await read_socks_address(conn)
        await conn.readexactly(2)  # CRLF
        session = await self._session(user, client_ip, port, "trojan")
        ctx = ProxyContext(self.server, user, session, client_ip, "trojan")
        try:
            if cmd == 1:
                await ctx.tcp(conn, host, dport)
            elif cmd == 3:
                await ctx.udp(TrojanPacketChannel(conn))
        except (BridgeError, LimitReached) as error:
            log.info("[%s] %s (trojan): %s", client_ip, user.name, error)
        finally:
            conn.close()
            self.server.release_session(session)

    # ------------------------------------------------------------ SOCKS5
    async def socks_conn(self, reader, writer, initial, client_ip, port, protocol="socks"):
        conn = Conn(TCPStream(reader, writer), initial)
        user = session = None
        try:
            head = await asyncio.wait_for(conn.readexactly(2), HANDSHAKE_TIMEOUT)
            methods = await conn.readexactly(head[1])
            if 2 not in methods:
                await conn.write(b"\x05\xff")
                return
            await conn.write(b"\x05\x02")
            ver = await conn.readexactly(1)
            ulen = await conn.readexactly(1)
            name = (await conn.readexactly(ulen[0])).decode("utf-8", "replace")
            plen = await conn.readexactly(1)
            password = (await conn.readexactly(plen[0])).decode("utf-8", "replace")
            if port == INTERNAL_PORT:   # WireGuard peers: one-time token of the sing-box WireGuard process
                wg = self.server.wireguard
                user = self.server.users.get(name) if wg.check_token(name, password) else None
            elif port == ENGINE_PORT:   # Reality/Hysteria2 users: "<protocol>/<user>" + token of the engine
                proto, _, uname = name.partition("/")
                engine = getattr(self.server, "engine", None)
                ok = proto in ("reality", "hysteria2") and engine is not None and engine.check_token(uname, password)
                user = self.server.users.get(uname) if ok else None
                protocol = proto if ok else protocol
            else:
                user = self.check_password(name, password, port) if ver == b"\x01" else None
            if user is None:
                log.warning("[%s port %d] SOCKS5: wrong user or password (%r)", client_ip, port, name)
                await conn.write(b"\x01\x01")
                return
            await conn.write(b"\x01\x00")
            req = await conn.readexactly(3)
            host, dport = await read_socks_address(conn)
            session = await self._session(user, client_ip, port, protocol)
            ctx = ProxyContext(self.server, user, session, client_ip, protocol)
            if req[1] == 1:
                async def connected():
                    await conn.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                try:
                    await ctx.tcp(conn, host, dport, on_connected=connected)
                except BridgeError:
                    await conn.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            elif req[1] == 3:
                await self._socks_udp(ctx, conn, writer, client_ip)
            else:
                await conn.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
        except (BridgeError, LimitReached) as error:
            log.info("[%s] SOCKS5 %s: %s", client_ip, user.name if user else "?", error)
        finally:
            conn.close()
            if session is not None:
                self.server.release_session(session)

    async def _socks_udp(self, ctx, conn, writer, client_ip):
        loop = asyncio.get_running_loop()
        local = writer.get_extra_info("sockname")
        family = socket.AF_INET6 if ":" in local[0] else socket.AF_INET
        client_ip = (writer.get_extra_info("peername") or (client_ip,))[0]  # the real address, even for WireGuard
        if client_ip.startswith("::ffff:"):
            client_ip = client_ip[7:]
        incoming = asyncio.Queue(maxsize=512)
        peer = {}

        class Proto(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                if addr[0] != client_ip and addr[0] != "::ffff:" + client_ip:
                    return
                peer["addr"] = addr
                if len(data) > 3 and data[2] == 0:
                    try:
                        incoming.put_nowait(data[3:])
                    except asyncio.QueueFull:
                        pass

        transport, _ = await loop.create_datagram_endpoint(Proto, local_addr=(local[0], 0), family=family)
        bound = transport.get_extra_info("sockname")

        class Channel(PacketChannel):
            async def read_message(self):
                return await incoming.get()

            async def write_message(self, message):
                if "addr" in peer:
                    transport.sendto(b"\x00\x00\x00" + message, peer["addr"])

            def close(self):
                incoming.put_nowait(None)

        await conn.write(b"\x05\x00\x00" + encode_address(bound[0], bound[1]))
        relay_task = asyncio.ensure_future(ctx.udp(Channel(conn)))
        try:
            while await conn.read():  # the association lives as long as the TCP connection
                pass
        finally:
            relay_task.cancel()
            transport.close()
            await asyncio.gather(relay_task, return_exceptions=True)

    # ------------------------------------------------------------ HTTP proxy
    def http_user(self, headers, port):
        value = headers.get("proxy-authorization", "")
        scheme, _, token = value.partition(" ")
        if scheme.lower() != "basic":
            return None
        try:
            name, _, password = base64.b64decode(token.strip()).decode("utf-8").partition(":")
        except (ValueError, UnicodeError):
            return None
        return self.check_password(name, password, port)

    @staticmethod
    def is_proxy_request(parts):
        return len(parts) == 3 and (parts[0] == "CONNECT" or parts[1].startswith("http://"))

    async def http_conn(self, reader, writer, parts, headers, raw, extra, client_ip, port):
        user = self.http_user(headers, port)
        conn = Conn(TCPStream(reader, writer), extra)
        if user is None:
            await conn.write(b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                             b"Proxy-Authenticate: Basic realm=\"Tapik Bridge\", charset=\"UTF-8\"\r\nContent-Length: 0\r\n\r\n")
            conn.close()
            return
        session = await self._session(user, client_ip, port, "http")
        ctx = ProxyContext(self.server, user, session, client_ip, "http")
        try:
            if parts[0] == "CONNECT":
                host, _, dport = parts[1].rpartition(":")
                host = host.strip("[]")

                async def connected():
                    await conn.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                try:
                    await ctx.tcp(conn, host, int(dport), on_connected=connected)
                except BridgeError:
                    await conn.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                return
            url = urllib.parse.urlsplit(parts[1])
            host = url.hostname or ""
            target = url.path or "/"
            if url.query:
                target += "?" + url.query
            head, _, _ = raw.partition(b"\r\n\r\n")
            lines = head.decode("latin-1").split("\r\n")[1:]
            kept = [l for l in lines if not l.lower().startswith(("proxy-", "connection:", "keep-alive:"))]
            request = (f"{parts[0]} {target} {parts[2]}\r\n" + "\r\n".join(kept)
                       + "\r\nConnection: close\r\n\r\n").encode("latin-1")
            conn.buffer[:0] = request
            try:
                await ctx.tcp(conn, host, url.port or 80)
            except BridgeError:
                await conn.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
        except (LimitReached, ValueError) as error:
            log.info("[%s] HTTP proxy %s: %s", client_ip, user.name, error)
        finally:
            conn.close()
            self.server.release_session(session)


# ---------------------------------------------------------------- share links
def user_links(cfg, entry, host, engine_state=None):
    """vless://, trojan://, socks:// and http:// links of one user for third-party apps
    (plus VLESS+Reality and Hysteria2 when the engine is on and its keys are known: engine_state)."""
    name = str(entry.get("name", ""))
    password = str(entry.get("password", ""))
    port = (entry.get("ports") or [cfg.get("port", 443)])[0] if entry.get("ports") else cfg.get("port", 443)
    tls = cfg.get("tls", True)
    server_host = f"[{host}]" if ":" in host else host
    sni = cfg.get("cert_name") or ""
    path = cfg.get("ws_path") or "/"
    insecure = tls and not cfg.get("cert")
    common = {"security": "tls" if tls else "none", "type": "ws", "path": path}
    if sni:
        common["sni"] = sni
        common["host"] = sni
    if insecure:
        common["allowInsecure"] = "1"
    tag = urllib.parse.quote(f"Tapik-{name}")
    links = {}
    protocols = cfg.get("protocols") or {}
    if protocols.get("vless", True):
        uid = user_uuid(name, password, entry.get("uuid", ""))
        q = dict(common, encryption="none")
        links["vless"] = f"vless://{uid}@{server_host}:{port}?{urllib.parse.urlencode(q)}#{tag}"
    if protocols.get("trojan", True):
        q = dict(common)
        links["trojan"] = (f"trojan://{urllib.parse.quote(name + ':' + password, safe='')}@{server_host}:{port}"
                           f"?{urllib.parse.urlencode(q)}#{tag}")
    proxy_ports = cfg.get("proxy_ports") or []
    if proxy_ports:
        cred = f"{urllib.parse.quote(name, safe='')}:{urllib.parse.quote(password, safe='')}"
        if protocols.get("socks", True):
            links["socks"] = f"socks5://{cred}@{server_host}:{proxy_ports[0]}#{tag}"
        if protocols.get("http", True):
            links["http"] = f"http://{cred}@{server_host}:{proxy_ports[0]}#{tag}"
    if engine_state:
        from .engine import user_links as engine_links
        links.update(engine_links(cfg, entry, host, engine_state,
                                  cert_pinned=bool(cfg.get("cert") and cfg.get("cert_name"))))
    return links
