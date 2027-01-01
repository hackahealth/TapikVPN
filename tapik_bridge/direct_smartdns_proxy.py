"""Manual, local-only direct Smart DNS HTTPS application proxy.

Not imported into ordinary startup. A caller must own the event loop,
provide authoritative protection state and coordinate EVERY local network
transition with the same lock and pre-transition stop hook. No OS mutation.
"""
from __future__ import annotations

import asyncio
import hmac
import ipaddress
import secrets
import socket
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

from .direct_smartdns import DirectAccessState, DirectSmartDNS, DirectSmartDnsDenied
from .direct_http_connect import (MAX_HEADER_BYTES, ConnectError, parse_connect,
                                  HTTP_OK, HTTP_BAD, HTTP_FORBIDDEN, HTTP_FAILED)
from .egress_policy import EgressDenied
from .tor_resolve import canonical_tor_hostname, public_tor_address

_HANDSHAKE = 8
_DNS_TIMEOUT = 16
_DIAL_TIMEOUT = 5
_WRITE_TIMEOUT = 3
_LOCK_TIMEOUT = 1
_MONITOR = .1
_MAX_CLIENTS = 16
_MAX_HELLO = 65536
_MAX_STREAM_SECONDS = 3600
_OK = b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"
_DENIED = b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00"


@dataclass(frozen=True)
class LocalProxyEndpoint:
    host: str
    port: int
    username: str = field(repr=False)
    password: str = field(repr=False)


def _canonical(value):
    try:
        return canonical_tor_hostname(value)
    except EgressDenied:
        raise DirectSmartDnsDenied("Direct mode requires a scoped public ASCII DNS name") from None


def _numeric(value):
    try:
        return str(public_tor_address(ipaddress.ip_address(value)))
    except (EgressDenied, TypeError, ValueError):
        raise DirectSmartDnsDenied("Direct DNS returned a non-public address") from None


def _verify_client_hello(body, host):
    """Check only the plaintext initial SNI; no TLS interception or decryption."""
    def invalid():
        return DirectSmartDnsDenied("Initial TLS ClientHello must name the selected HTTPS destination")
    pos = 0
    def take(n):
        nonlocal pos
        if n < 0 or pos+n > len(body):
            raise invalid()
        val=body[pos:pos+n]
        pos+=n
        return val
    def number(n):
        return int.from_bytes(take(n), "big")
    if take(2) not in (b"\x03\x01", b"\x03\x02", b"\x03\x03"):
        raise invalid()
    take(32)
    session_len=number(1)
    if session_len > 32:
        raise invalid()
    take(session_len)
    cipher_len=number(2)
    if cipher_len < 2 or cipher_len % 2:
        raise invalid()
    take(cipher_len)
    comp_len=number(1)
    if comp_len == 0:
        raise invalid()
    take(comp_len)
    ext_len=number(2)
    if pos+ext_len != len(body):
        raise invalid()
    found=False
    seen=set()
    while pos < len(body):
        typ=number(2)
        item=take(number(2))
        if typ in seen or typ == 0xfe0d:  # no ECH: cannot inspect actual name
            raise invalid()
        seen.add(typ)
        if typ != 0:
            continue
        if len(item)<5 or int.from_bytes(item[:2],"big") != len(item)-2 or item[2]!=0:
            raise invalid()
        length=int.from_bytes(item[3:5],"big")
        if length == 0 or len(item) != 5+length:
            raise invalid()
        try:
            sni=item[5:].decode("ascii")
        except UnicodeError:
            raise invalid() from None
        if _canonical(sni) != host:
            raise invalid()
        found=True
    if not found:
        raise invalid()


async def _read_initial_hello(reader, host):
    wire=bytearray()
    handshake=bytearray()
    expected=None
    while len(wire)<_MAX_HELLO:
        header=await reader.readexactly(5)
        n=int.from_bytes(header[3:5],"big")
        if header[:3] not in (b"\x16\x03\x01", b"\x16\x03\x02", b"\x16\x03\x03") or not 1<=n<=16384 or len(wire)+5+n>_MAX_HELLO:
            raise DirectSmartDnsDenied("Expected a bounded initial TLS ClientHello")
        block=await reader.readexactly(n)
        wire.extend(header+block)
        handshake.extend(block)
        if len(handshake)>=4 and expected is None:
            expected=4+int.from_bytes(handshake[1:4],"big")
            if handshake[0]!=1 or expected<=4 or expected>_MAX_HELLO:
                raise DirectSmartDnsDenied("Expected a bounded initial TLS ClientHello")
        if expected is not None and len(handshake)>=expected:
            if len(handshake)!=expected:
                raise DirectSmartDnsDenied("Ambiguous initial TLS handshake")
            _verify_client_hello(bytes(handshake[4:]),host)
            return bytes(wire)
    raise DirectSmartDnsDenied("Initial TLS ClientHello is too large")


class DirectSmartDNSProxy:
    """One manually started authenticated loopback SOCKS5 application listener
    with an explicitly optional, independently authenticated HTTP CONNECT companion.

    Application must use remote hostname mode and verify its own TLS peer.
    No literal IP, BIND, UDP, non-443, unscoped host, auto-discovery or fallback.
    A caller must call stop() BEFORE any OS/VPN transition and serialize with
    transition_guard. Polling is a secondary guard for unknown/external state,
    not a substitute for authoritative coordination or a system firewall.
    """

    def __init__(self, adapter: DirectSmartDNS, *, state, transition_guard: asyncio.Lock):
        if not isinstance(adapter,DirectSmartDNS) or not callable(state) or not isinstance(transition_guard,asyncio.Lock):
            raise DirectSmartDnsDenied("Direct proxy needs an authorized resolver and coordinated protection state")
        self._adapter=adapter
        self._state=state
        self._guard=transition_guard
        self._server=None
        self._http_server=None
        self._http_endpoint=None
        self._epoch=0
        self._watch=None
        self._clients=set()
        self._writers={}
        self._endpoint=None
        self._running=False
        self._stopping=False

    def _check_state(self):
        if not self._adapter.enabled:
            raise DirectSmartDnsDenied("Direct Smart DNS is disabled")
        try:
            state=self._state()
        except Exception:
            raise DirectSmartDnsDenied("Direct network state is unknown") from None
        if not isinstance(state,DirectAccessState):
            raise DirectSmartDnsDenied("Direct network state is unknown")
        state.assert_safe()

    def _check(self, hostname=None):
        if not self._running:
            raise DirectSmartDnsDenied("Direct application proxy stopped")
        self._check_state()
        if hostname is not None:
            self._adapter._check(hostname,443,self._state)

    @asynccontextmanager
    async def _locked(self):
        try:
            await asyncio.wait_for(self._guard.acquire(),_LOCK_TIMEOUT)
        except asyncio.TimeoutError:
            raise DirectSmartDnsDenied("Network transition in progress; direct proxy refused") from None
        try:
            yield
        finally:
            self._guard.release()

    @property
    def endpoint(self):
        return self._endpoint if self._running else None

    @property
    def http_endpoint(self):
        """Optional loopback HTTP CONNECT endpoint, available only in this active session."""
        return self._http_endpoint if self._running else None

    async def start(self, *, confirmed: bool, http_connect: bool = False):
        if (confirmed is not True or type(http_connect) is not bool or self._running or self._stopping):
            raise DirectSmartDnsDenied("Explicit fresh direct application-mode confirmation required")
        epoch=self._epoch
        async with self._locked():
            if self._running or self._stopping or epoch != self._epoch:
                raise DirectSmartDnsDenied("A direct application session already exists or was stopped")
            self._check_state()
            def fresh():
                if epoch != self._epoch or self._stopping:
                    raise DirectSmartDnsDenied("Direct application session was stopped")
                self._check_state()
            # Distinct random credentials per listener and per session: never persisted or logged.
            try:
                self._server=await asyncio.start_server(self._accepted,"127.0.0.1",0,
                                                       limit=_MAX_HELLO,start_serving=False)
                fresh()
                if http_connect:
                    self._http_server=await asyncio.start_server(self._accepted_http,"127.0.0.1",0,
                                                                limit=MAX_HEADER_BYTES,start_serving=False)
                    fresh()
                server=self._server
                companion=self._http_server
                self._endpoint=LocalProxyEndpoint("127.0.0.1",server.sockets[0].getsockname()[1],
                                                  secrets.token_urlsafe(18),secrets.token_urlsafe(32))
                if companion is not None:
                    self._http_endpoint=LocalProxyEndpoint("127.0.0.1",companion.sockets[0].getsockname()[1],
                                                           secrets.token_urlsafe(18),secrets.token_urlsafe(32))
                self._running=True
                await server.start_serving()
                fresh()
                if companion is not None:
                    await companion.start_serving()
                    fresh()
                self._check()
                self._watch=asyncio.create_task(self._monitor())
                return self._endpoint
            except BaseException:
                await self.stop()
                raise

    async def stop(self):
        """Abort both local listeners and all streams. Idempotent; no outbound shutdown traffic."""
        self._epoch+=1  # invalidate even a stop racing an in-flight start
        if self._stopping:
            while self._stopping:
                await asyncio.sleep(0)
            return
        self._stopping=True
        try:
            self._running=False
            self._endpoint=None
            self._http_endpoint=None
            for writer in tuple(self._writers.values()):
                writer.transport.abort()
            listeners=[s for s in (self._server,self._http_server) if s is not None]
            self._server=None
            self._http_server=None
            for server in listeners:
                server.close()
            for server in listeners:
                await server.wait_closed()
            current=asyncio.current_task()
            tasks=[t for t in self._clients if t is not current]
            if self._watch is not None and self._watch is not current:
                tasks.append(self._watch)
            self._watch=None
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            self._stopping=False

    async def _monitor(self):
        try:
            while self._running:
                await asyncio.sleep(_MONITOR)
                self._check()
        except DirectSmartDnsDenied:
            await self.stop()

    def _accepted_http(self,reader,writer):
        self._accepted(reader,writer,http=True)

    def _accepted(self,reader,writer,*,http=False):
        if not self._running or len(self._clients)>=_MAX_CLIENTS or (http and self._http_endpoint is None):
            writer.transport.abort()
            return
        task=asyncio.create_task(self._connection(reader,writer,http=http))
        self._clients.add(task)
        self._writers[task]=writer
        def finished(ended):
            self._clients.discard(ended)
            owned=self._writers.pop(ended,None)
            if owned is not None:
                owned.transport.abort()
            if not ended.cancelled():
                ended.exception()  # retrieve unexpected exception; never log secrets
        task.add_done_callback(finished)

    async def _auth_and_request(self,reader,writer):
        self._check()
        version,count=await reader.readexactly(2)
        methods=await reader.readexactly(count)
        if version!=5 or 2 not in methods:
            writer.write(b"\x05\xff")
            await writer.drain()
            raise DirectSmartDnsDenied("Local SOCKS authentication required")
        writer.write(b"\x05\x02")
        await writer.drain()
        version,length=await reader.readexactly(2)
        username=await reader.readexactly(length)
        length=(await reader.readexactly(1))[0]
        password=await reader.readexactly(length)
        self._check()
        endpoint=self._endpoint
        valid=(version==1 and endpoint is not None and
               hmac.compare_digest(username,endpoint.username.encode()) and
               hmac.compare_digest(password,endpoint.password.encode()))
        writer.write(b"\x01\x00" if valid else b"\x01\x01")
        await writer.drain()
        if not valid:
            raise DirectSmartDnsDenied("Local SOCKS authentication rejected")
        hdr=await reader.readexactly(4)
        if hdr != b"\x05\x01\x00\x03":
            writer.write(_DENIED)
            await writer.drain()
            raise DirectSmartDnsDenied("Only named TCP CONNECT is supported")
        length=(await reader.readexactly(1))[0]
        try:
            host=_canonical((await reader.readexactly(length)).decode("ascii"))
        except UnicodeError:
            raise DirectSmartDnsDenied("Invalid direct hostname") from None
        port=int.from_bytes(await reader.readexactly(2),"big")
        if port!=443:
            writer.write(_DENIED)
            await writer.drain()
            raise DirectSmartDnsDenied("Only named HTTPS port 443 permitted")
        self._check(host)
        return host

    async def _local_reply(self,writer,response):
        # No error/authorization reply after a state transition has become unsafe.
        async with self._locked():
            self._check()
            writer.write(response)
            await asyncio.wait_for(writer.drain(),_WRITE_TIMEOUT)
            self._check()

    async def _auth_http_and_request(self,reader,writer):
        self._check()
        endpoint=self._http_endpoint
        if endpoint is None:
            raise DirectSmartDnsDenied("HTTP CONNECT companion stopped")
        try:
            header=await reader.readuntil(b"\r\n\r\n")
            self._check()
            if self._http_endpoint is not endpoint:
                raise DirectSmartDnsDenied("HTTP CONNECT companion changed")
            host=parse_connect(header,username=endpoint.username,password=endpoint.password)
        except asyncio.LimitOverrunError:
            await self._local_reply(writer,HTTP_BAD)
            raise DirectSmartDnsDenied("Invalid local HTTP CONNECT") from None
        except ConnectError as error:
            await self._local_reply(writer,error.reply)
            raise DirectSmartDnsDenied("Invalid local HTTP CONNECT") from None
        try:
            self._check(host)
        except DirectSmartDnsDenied:
            await self._local_reply(writer,HTTP_FORBIDDEN)
            raise
        return host

    async def _dial(self,host):
        async with self._locked():
            self._check(host)
            result=await asyncio.wait_for(self._adapter.resolve(host,state=self._state),_DNS_TIMEOUT)
            if (result.server_name!=host or result.port!=443 or result.tls_required is not True
                    or result.source_ip_visible is not True or not result.addresses):
                raise DirectSmartDnsDenied("Invalid direct DNS result")
            addresses=[_numeric(ip) for ip in result.addresses]
            # Only one vetted endpoint. No retry or alternate routing provider.
            numeric=addresses[0]
            self._check(host)
            family=socket.AF_INET6 if ":" in numeric else socket.AF_INET
            upstream=await asyncio.wait_for(asyncio.open_connection(numeric,443,family=family,
                        flags=socket.AI_NUMERICHOST),_DIAL_TIMEOUT)
            try:
                self._check(host)
                return upstream
            except BaseException:
                upstream[1].transport.abort()
                raise

    async def _write(self,writer,data,host):
        async with self._locked():
            self._check(host)
            writer.write(data)
            await asyncio.wait_for(writer.drain(),_WRITE_TIMEOUT)
            self._check(host)

    async def _pump(self,reader,writer,host):
        while True:
            self._check(host)
            data=await reader.read(16384)
            self._check(host)
            if not data:
                return
            await self._write(writer,data,host)

    async def _stream(self,reader,writer,remote_reader,remote_writer,host):
        initial=await asyncio.wait_for(_read_initial_hello(reader,host),_HANDSHAKE)
        await self._write(remote_writer,initial,host)
        tasks=[asyncio.create_task(self._pump(reader,remote_writer,host)),
               asyncio.create_task(self._pump(remote_reader,writer,host))]
        try:
            await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)

    async def _connection(self,reader,writer,*,http=False):
        remote_writer=None
        try:
            authenticate=self._auth_http_and_request if http else self._auth_and_request
            host=await asyncio.wait_for(authenticate(reader,writer),_HANDSHAKE)
            try:
                remote_reader,remote_writer=await self._dial(host)
            except (DirectSmartDnsDenied,OSError,asyncio.TimeoutError):
                # Local reply only; no fallback. If protection changed, abort immediately.
                if http:
                    await self._local_reply(writer,HTTP_FAILED)
                else:
                    self._check()
                    writer.write(_DENIED)
                    await writer.drain()
                return
            await self._write(writer,HTTP_OK if http else _OK,host)
            await asyncio.wait_for(self._stream(reader,writer,remote_reader,remote_writer,host),_MAX_STREAM_SECONDS)
        except (DirectSmartDnsDenied,OSError,asyncio.TimeoutError,asyncio.IncompleteReadError):
            pass
        finally:
            if remote_writer is not None:
                remote_writer.transport.abort()
            writer.transport.abort()
