"""Stream multiplexing over one bridge WebSocket (CMD_MUX).

One long-lived TLS/WebSocket connection carries every proxied TCP connection and UDP
association, instead of one TLS connection per stream. That removes the burst of parallel
TLS handshakes to one IP (easy to spot and block) and saves a round trip per connection.

After the WebSocket upgrade:
    client -> server : CMD_MUX(1) + UTF-8 JSON hello {"client": platform, "version": "x.y.z"}
    server -> client : STATUS(1) + UTF-8 JSON info (as for PING, plus "mux": 1 and "ipv6")
Then every WS binary message is one frame:
    TYPE(1) STREAM_ID(4, big-endian) PAYLOAD
    SYN       client opens a TCP stream; payload = ADDRESS
    SYN_UDP   client opens a UDP association; then every DATA payload = ADDRESS + datagram
    REPLY     server answer to SYN/SYN_UDP; payload = STATUS(1)
    DATA      stream bytes (TCP) or one datagram (UDP)
    CLOSE     the stream is finished/aborted (either side)
    WINDOW    flow control: payload = uint32 bytes the sender may send in addition
    KEEPALIVE stream id 0; the server echoes it
TCP streams start with MUX_WINDOW bytes of credit in each direction, so one slow stream never
blocks the others or fills memory. Client stream ids are odd and increase.
"""

import asyncio
import logging
import struct
import time

from .protocol import ST_BAD_REQUEST, ST_OK, STATUS_TEXT, BridgeError

MUX_SYN = 1
MUX_SYN_UDP = 2
MUX_REPLY = 3
MUX_DATA = 4
MUX_CLOSE = 5
MUX_WINDOW = 6
MUX_KEEPALIVE = 7

MUX_WINDOW_SIZE = 512 * 1024
MUX_WINDOW_STEP = 64 * 1024
MUX_CHUNK = 16 * 1024
UDP_QUEUE = 512
KEEPALIVE_INTERVAL = 15
CLIENT_DEAD_AFTER = 45      # seconds without any frame from the server
SERVER_IDLE_TIMEOUT = 120   # seconds without any frame from the client

_HEAD = struct.Struct("!BI")
log = logging.getLogger("tapik_bridge.mux")


def mux_frame(kind, sid, payload=b""):
    return _HEAD.pack(kind, sid) + payload


def parse_mux(message):
    if len(message) < _HEAD.size:
        raise BridgeError("short mux frame", ST_BAD_REQUEST)
    kind, sid = _HEAD.unpack_from(message)
    return kind, sid, message[_HEAD.size:]


def _ignore_result(future):
    if not future.cancelled():
        future.exception()


class MuxStream:
    """One logical connection inside a session.

    TCP: read()/write()/close() like protocol.TCPStream, so protocol.relay() works.
    UDP: read_message()/write_message()/close() like protocol.WSStream.
    """

    def __init__(self, session, sid, udp=False):
        self.session = session
        self.sid = sid
        self.udp = udp
        self.inbox = asyncio.Queue()
        self.send_credit = MUX_WINDOW_SIZE
        self.credit_event = asyncio.Event()
        self.credit_event.set()
        self.unacked = 0
        self.closed = False          # no more data will arrive
        self.close_sent = False
        self.reply = asyncio.get_running_loop().create_future()

    # ---------------------------------------------------------- from the session reader
    def feed(self, data):
        if self.closed:
            return
        if self.udp and self.inbox.qsize() >= UDP_QUEUE:
            return  # drop, like a congested network
        self.inbox.put_nowait(data)

    def grant(self, n):
        self.send_credit += n
        self.credit_event.set()

    def remote_closed(self):
        self.close_sent = True  # the peer already knows
        if not self.closed:
            self.closed = True
            self.inbox.put_nowait(b"")
        self.credit_event.set()
        if not self.reply.done():
            self.reply.set_result(None)

    # ---------------------------------------------------------- reading
    async def read(self):
        if self.closed and self.inbox.empty():
            return b""
        data = await self.inbox.get()
        if not data:
            self.inbox.put_nowait(b"")  # keep returning EOF
            return b""
        if not self.udp:
            self.unacked += len(data)
            if self.unacked >= MUX_WINDOW_STEP:
                n, self.unacked = self.unacked, 0
                self.session.post(MUX_WINDOW, self.sid, struct.pack("!I", n))
        return data

    async def read_message(self):
        data = await self.read()
        return data if data else None

    # ---------------------------------------------------------- writing
    async def write(self, data):
        view = memoryview(data)
        while len(view):
            if self.closed or self.session.closed:
                raise ConnectionError("bridge stream closed")
            if self.udp:
                n = len(view)
            else:
                while self.send_credit <= 0:
                    self.credit_event.clear()
                    await self.credit_event.wait()
                    if self.closed or self.session.closed:
                        raise ConnectionError("bridge stream closed")
                n = min(len(view), MUX_CHUNK, self.send_credit)
                self.send_credit -= n
            await self.session.send(MUX_DATA, self.sid, bytes(view[:n]))
            view = view[n:]

    async def write_message(self, data):
        if self.closed or self.session.closed:
            raise ConnectionError("bridge stream closed")
        await self.session.send(MUX_DATA, self.sid, data)

    # ---------------------------------------------------------- closing
    def close(self):
        if not self.close_sent:
            self.close_sent = True
            self.session.post(MUX_CLOSE, self.sid)
        if not self.closed:
            self.closed = True
            self.inbox.put_nowait(b"")
        self.credit_event.set()
        self.session.streams.pop(self.sid, None)


class MuxSession:
    def __init__(self, ws, is_client, on_open=None, idle_timeout=None):
        self.ws = ws
        self.is_client = is_client
        self.on_open = on_open            # server: async callback(stream, payload)
        self.idle_timeout = idle_timeout
        self.streams = {}
        self.closed = False
        self.closed_event = asyncio.Event()
        self.last_rx = time.monotonic()
        self.next_sid = 1
        self.rtt = None                   # client: round trip of the last keepalive, seconds
        self._keepalive_sent = 0.0
        self._lock = asyncio.Lock()
        self._tasks = set()

    def _spawn(self, coro):
        task = asyncio.ensure_future(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        task.add_done_callback(_ignore_result)
        return task

    async def send(self, kind, sid, payload=b""):
        if self.closed:
            raise ConnectionError("bridge session closed")
        async with self._lock:
            if self.closed:
                raise ConnectionError("bridge session closed")
            try:
                await self.ws.write_message(mux_frame(kind, sid, payload))
            except (OSError, ConnectionError) as error:
                self.shutdown()
                raise ConnectionError(f"bridge connection lost: {error}")

    def post(self, kind, sid, payload=b""):
        """Send without waiting (from synchronous code such as close())."""
        if not self.closed:
            self._spawn(self.send(kind, sid, payload))

    async def run(self):
        """Read frames until the connection ends."""
        try:
            while True:
                if self.idle_timeout:
                    message = await asyncio.wait_for(self.ws.read_message(), self.idle_timeout)
                else:
                    message = await self.ws.read_message()
                if message is None:
                    break
                self.last_rx = time.monotonic()
                kind, sid, payload = parse_mux(message)
                stream = self.streams.get(sid)
                if kind == MUX_DATA:
                    if stream is not None:
                        stream.feed(payload)
                elif kind == MUX_WINDOW:
                    if stream is not None and len(payload) == 4:
                        stream.grant(struct.unpack("!I", payload)[0])
                elif kind == MUX_CLOSE:
                    if stream is not None:
                        self.streams.pop(sid, None)
                        stream.remote_closed()
                elif kind == MUX_REPLY:
                    if stream is not None and not stream.reply.done():
                        stream.reply.set_result(payload[0] if payload else ST_BAD_REQUEST)
                elif kind == MUX_KEEPALIVE:
                    if not self.is_client:
                        self.post(MUX_KEEPALIVE, 0)
                    elif self._keepalive_sent:
                        self.rtt = time.monotonic() - self._keepalive_sent
                        self._keepalive_sent = 0.0
                elif kind in (MUX_SYN, MUX_SYN_UDP) and not self.is_client and self.on_open:
                    if sid in self.streams or sid == 0:
                        continue
                    stream = MuxStream(self, sid, udp=kind == MUX_SYN_UDP)
                    self.streams[sid] = stream
                    self._spawn(self.on_open(stream, payload))
        except asyncio.TimeoutError:
            log.debug("mux session idle timeout")
        except (asyncio.IncompleteReadError, ConnectionError, OSError, BridgeError) as error:
            log.debug("mux session ended: %r", error)
        finally:
            self.shutdown()

    def shutdown(self):
        if self.closed:
            return
        self.closed = True
        for stream in list(self.streams.values()):
            stream.remote_closed()
        self.streams.clear()
        self.ws.close()
        self.closed_event.set()

    def close(self):
        """Close the session and every stream in it."""
        self.shutdown()

    async def wait_closed(self):
        await self.closed_event.wait()
        for task in list(self._tasks):
            task.cancel()

    # ---------------------------------------------------------- client side
    async def open_stream(self, udp=False, address=b"", timeout=20):
        if self.closed:
            raise ConnectionError("bridge session closed")
        sid = self.next_sid
        self.next_sid += 2
        stream = MuxStream(self, sid, udp=udp)
        self.streams[sid] = stream
        try:
            await self.send(MUX_SYN_UDP if udp else MUX_SYN, sid, address)
            status = await asyncio.wait_for(asyncio.shield(stream.reply), timeout)
        except asyncio.TimeoutError:
            stream.close()
            raise BridgeError("bridge did not answer the request")
        except BaseException:
            stream.close()
            raise
        if status is None:
            stream.close()
            raise ConnectionError("bridge connection lost")
        if status != ST_OK:
            stream.close_sent = True  # the server already dropped it
            stream.close()
            raise BridgeError(STATUS_TEXT.get(status, f"error {status}"), status)
        return stream

    async def keepalive(self, on_dead=None):
        self._keepalive_sent = time.monotonic()
        self.post(MUX_KEEPALIVE, 0)   # first round-trip measurement right away
        while not self.closed:
            try:
                await asyncio.wait_for(self.closed_event.wait(), KEEPALIVE_INTERVAL)
                return
            except asyncio.TimeoutError:
                pass
            if time.monotonic() - self.last_rx > CLIENT_DEAD_AFTER:
                if on_dead:
                    on_dead()
                self.shutdown()
                return
            if not self._keepalive_sent:
                self._keepalive_sent = time.monotonic()
            self.post(MUX_KEEPALIVE, 0)
