"""Split the TLS ClientHello sent to the Bridge (roadmap phase 7.3, experimental, off by default).

Some DPI boxes read the server name only from the first TCP segment or the first TLS record. The
doctor finds which split passes (``split_2b``, ``split_5b``, ``split_midsni``, ``rec_split_2``,
``rec_split_5``); this module sends the real handshake that way. Only the first TLS record (the
ClientHello) is touched; the server reassembles it as TLS allows, so the Bridge needs no change.

Implementation: a plain TCP connection is wrapped in a transport whose first write is cut with
diagnose.wire.segments_for_mode, then ``loop.start_tls`` runs the normal handshake over it.
Idea from FilterNet's DPI probe modes (https://github.com/v7lthronyx1/filternet, MIT, Aiden Azad).
"""

import asyncio
import socket

from .diagnose import wire

MODES = ("split_2b", "split_5b", "split_midsni", "rec_split_2", "rec_split_5")


def split_first_record(data, sni, mode):
    """[(bytes, delay_s)] for a buffer that starts with the ClientHello record."""
    if mode not in MODES:
        raise ValueError(f"unknown TLS fragment mode {mode!r}; use one of {', '.join(MODES)}")
    if len(data) < 5 or data[0] != 0x16:
        return [(data, 0.0)]
    length = int.from_bytes(data[3:5], "big")
    if len(data) < 5 + length:
        return [(data, 0.0)]
    hello, rest = data[5:5 + length], data[5 + length:]
    parts = wire.segments_for_mode(hello, sni or "", mode)
    if rest:
        parts.append((rest, 0.0))
    return parts


class FragmentingTransport(asyncio.Transport):
    """Delegates to a TCP transport; the first write is sent in pieces with small pauses and any
    later write waits until the pieces are out (order is kept)."""

    _start_tls_compatible = True

    def __init__(self, inner, mode, sni, loop):
        super().__init__()
        self._inner, self._mode, self._sni, self._loop = inner, mode, sni, loop
        self._first = True
        self._queue = None
        self.pieces = 0

    def write(self, data):
        if self._first:
            self._first = False
            parts = split_first_record(bytes(data), self._sni, self._mode)
            self.pieces = len(parts)
            self._queue = []
            self._send(parts, 0)
        elif self._queue is not None:
            self._queue.append(bytes(data))
        else:
            self._inner.write(data)

    def _send(self, parts, index):
        while index < len(parts):
            if self._inner.is_closing():
                return
            piece, delay = parts[index]
            self._inner.write(piece)
            index += 1
            if delay and index < len(parts):
                self._loop.call_later(delay, self._send, parts, index)
                return
        queued, self._queue = self._queue or [], None
        for data in queued:
            self._inner.write(data)

    def writelines(self, chunks):
        for chunk in chunks:
            self.write(chunk)

    # plain delegation
    def get_extra_info(self, name, default=None):
        return self._inner.get_extra_info(name, default)

    def is_closing(self):
        return self._inner.is_closing()

    def close(self):
        self._inner.close()

    def abort(self):
        self._inner.abort()

    def set_protocol(self, protocol):
        self._inner.set_protocol(protocol)

    def get_protocol(self):
        return self._inner.get_protocol()

    def is_reading(self):
        return self._inner.is_reading()

    def pause_reading(self):
        self._inner.pause_reading()

    def resume_reading(self):
        self._inner.resume_reading()

    def set_write_buffer_limits(self, high=None, low=None):
        self._inner.set_write_buffer_limits(high, low)

    def get_write_buffer_size(self):
        return self._inner.get_write_buffer_size()

    def get_write_buffer_limits(self):
        return self._inner.get_write_buffer_limits()

    def can_write_eof(self):
        return self._inner.can_write_eof()

    def write_eof(self):
        self._inner.write_eof()


async def open_connection(host, port, ssl, server_hostname=None, mode="split_2b", limit=2 ** 16):
    """Like asyncio.open_connection(host, port, ssl=..., server_hostname=...) with a split ClientHello."""
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader(limit=limit, loop=loop)
    protocol = asyncio.StreamReaderProtocol(reader, loop=loop)
    transport, _ = await loop.create_connection(lambda: protocol, host, port)
    try:
        sock = transport.get_extra_info("socket")
        if sock is not None:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        wrapper = FragmentingTransport(transport, mode, server_hostname, loop)
        tls = await loop.start_tls(wrapper, protocol, ssl, server_hostname=server_hostname)
    except BaseException:
        transport.close()
        raise
    protocol._over_ssl = True          # as asyncio.open_connection(ssl=...) would set
    writer = asyncio.StreamWriter(tls, protocol, reader, loop)
    protocol._stream_writer = writer
    return reader, writer
