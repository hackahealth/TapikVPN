"""GRE relay for PPTP clients that cannot send GRE themselves (Android apps have no raw sockets).

A client opens a stream to the special destination ``gre.tapik`` and writes 6 bytes: the PPTP server's
IPv4 address and the call ID it chose; then both directions carry ``[length:2][GRE packet]``. The
bridge sends and receives the GRE packets (IP protocol 47) itself, with a raw socket: on Linux this
needs root or CAP_NET_RAW (see deploy/tapik-bridge.service).
"""

import asyncio
import logging
import socket
import struct

log = logging.getLogger("tapik.gre")

HOST = "gre.tapik"
IPPROTO_GRE = 47
MAX_FRAME = 4096


class GreError(Exception):
    pass


class GreRelay:
    def __init__(self):
        self._sock = None
        self._routes = {}      # (server ip, call id) -> GreStream
        self.error = ""

    def _open(self):
        if self._sock is not None:
            return
        if not hasattr(socket, "SOCK_RAW") or not hasattr(socket, "AF_INET"):
            raise GreError("this system cannot send GRE")
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, IPPROTO_GRE)
        except PermissionError:
            raise GreError("the bridge needs root or CAP_NET_RAW to relay PPTP (GRE)")
        except OSError as error:
            raise GreError(f"cannot open a GRE socket: {error}")
        sock.setblocking(False)
        asyncio.get_running_loop().add_reader(sock.fileno(), self._readable)
        self._sock = sock
        log.info("GRE relay for PPTP clients is active")

    def _readable(self):
        while True:
            try:
                data, addr = self._sock.recvfrom(65535)
            except (BlockingIOError, InterruptedError):
                return
            except OSError as error:
                log.warning("GRE receive: %s", error)
                return
            if len(data) < 20:
                continue
            ihl = (data[0] & 0x0F) * 4
            gre = data[ihl:]
            if len(gre) < 8 or struct.unpack("!H", gre[2:4])[0] != 0x880B:
                continue
            call = struct.unpack("!H", gre[6:8])[0]
            stream = self._routes.get((addr[0], call))
            if stream is not None:
                stream.deliver(gre)

    def register(self, stream, ip, call):
        self._open()
        key = (ip, call)
        old = self._routes.get(key)
        if old is not None and old is not stream:
            old.close()
        self._routes[key] = stream

    def unregister(self, stream):
        for key in [k for k, v in self._routes.items() if v is stream]:
            del self._routes[key]

    def send(self, ip, gre):
        try:
            self._sock.sendto(gre, (ip, 0))
        except OSError as error:
            log.debug("GRE send to %s: %s", ip, error)

    def stream(self, check_ip):
        return GreStream(self, check_ip)


class GreStream:
    """The bridge's side of one client's GRE relay, used like a TCP stream by the relay loop."""

    def __init__(self, relay, check_ip):
        self.relay = relay
        self.check_ip = check_ip
        self.ip = None
        self._in = b""
        self._queue = asyncio.Queue(maxsize=512)
        self._closed = False

    def deliver(self, gre):
        if self._closed or len(gre) > MAX_FRAME:
            return
        try:
            self._queue.put_nowait(struct.pack("!H", len(gre)) + gre)
        except asyncio.QueueFull:
            pass

    async def read(self) -> bytes:
        if self._closed:
            return b""
        first = await self._queue.get()
        if not first:
            return b""
        parts = [first]
        while not self._queue.empty() and len(parts) < 64:
            item = self._queue.get_nowait()
            if not item:
                self._closed = True
                break
            parts.append(item)
        return b"".join(parts)

    async def write(self, data: bytes):
        self._in += data
        if self.ip is None:
            if len(self._in) < 6:
                return
            ip = socket.inet_ntoa(self._in[:4])
            call = struct.unpack("!H", self._in[4:6])[0]
            self._in = self._in[6:]
            if not self.check_ip(ip):
                raise GreError(f"{ip} is a private/local address")
            self.relay.register(self, ip, call)
            self.ip = ip
        while len(self._in) >= 2:
            n = struct.unpack("!H", self._in[:2])[0]
            if len(self._in) < 2 + n:
                break
            gre, self._in = self._in[2:2 + n], self._in[2 + n:]
            if n >= 8:
                self.relay.send(self.ip, gre)
        if len(self._in) > 2 * MAX_FRAME:
            raise GreError("bad GRE frame")

    def close(self):
        if self._closed:
            return
        self._closed = True
        self.relay.unregister(self)
        try:
            self._queue.put_nowait(b"")
        except asyncio.QueueFull:
            pass
