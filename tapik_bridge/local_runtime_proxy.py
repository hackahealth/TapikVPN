"""Explicit local app SOCKS adapter for an independently operated local runtime.

No provider discovery, process launching, downloads, system proxy/TUN/DNS changes
or connection to any address other than the operator-selected literal loopback.
The external runtime owns remote DNS/traffic, credentials and security policy.
"""
from __future__ import annotations

import argparse
import asyncio
import hmac
import ipaddress
import secrets
import sys
from dataclasses import dataclass,field

from .egress_policy import EgressDenied
from .protocol import BridgeError,TCPStream,close_writer,encode_address,read_socks_address,relay
from .tor_resolve import canonical_tor_hostname,public_tor_address

LOOPBACK="127.0.0.1"
MAX_CLIENTS=32
TIMEOUT=5
MAX_STREAM_SECONDS=3600
DENIED=b"\x05\x02\x00\x01"+b"\x00"*6
FAILED=b"\x05\x01\x00\x01"+b"\x00"*6
OK=b"\x05\x00\x00\x01"+b"\x00"*6
UNSUPPORTED=b"\x05\x07\x00\x01"+b"\x00"*6

class RuntimeProxyError(ValueError):
    """Redacted local-runtime failure."""

@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int
    username: str=field(repr=False)
    password: str=field(repr=False)

def _port(value, *, allow_zero=False):
    if type(value) is not int or not (0 if allow_zero else 1)<=value<=65535:
        raise RuntimeProxyError("Invalid local port")
    return value

def _target(host,port):
    _port(port)
    if port in (53,853):
        raise RuntimeProxyError("Standalone application proxy does not carry DNS relay")
    try:
        address=ipaddress.ip_address(host)
    except ValueError:
        try: return canonical_tor_hostname(host)
        except EgressDenied:
            raise RuntimeProxyError("Unsupported destination hostname") from None
    try: return str(public_tor_address(address))
    except EgressDenied:
        raise RuntimeProxyError("Private or special numeric destination refused") from None

async def _method(reader,writer):
    writer.write(b"\x05\x01\x00")
    await writer.drain()
    if await reader.readexactly(2)!=b"\x05\x00":
        raise RuntimeProxyError("Local runtime does not accept standard no-auth SOCKS5")

class LocalRuntimeProxy:
    """Separate, ephemeral authenticated application listener, never a VPN."""

    def __init__(self, runtime_host, runtime_port, *, listen_port=0):
        if runtime_host != LOOPBACK:
            raise RuntimeProxyError("Runtime must use literal 127.0.0.1")
        self.runtime_port=_port(runtime_port)
        self.listen_port=_port(listen_port,allow_zero=True)
        if self.listen_port==self.runtime_port:
            raise RuntimeProxyError("Runtime and proxy listener ports must differ")
        self._server=None
        self._endpoint=None
        self._tasks=set()
        self._writers=set()
        self._running=False
        self._starting=False
        self._epoch=0
        self._lock=asyncio.Lock()

    @property
    def endpoint(self):
        return self._endpoint if self._running else None

    async def _connect_runtime(self):
        # Literal loopback: no DNS or external socket target is ever opened.
        reader,writer=await asyncio.wait_for(asyncio.open_connection(LOOPBACK,self.runtime_port),TIMEOUT)
        self._writers.add(writer)
        try:
            await asyncio.wait_for(_method(reader,writer),TIMEOUT)
            return reader,writer
        except BaseException:
            close_writer(writer); self._writers.discard(writer)
            raise

    async def start(self, *, confirmed):
        if confirmed is not True or self._running or self._starting:
            raise RuntimeProxyError("Explicit fresh application-only consent required")
        epoch=self._epoch
        self._starting=True
        try:
            async with self._lock:
                if epoch!=self._epoch:
                    raise RuntimeProxyError("Runtime proxy start cancelled")
                # Probe only SOCKS method agreement. Do not send a destination.
                try:
                    _,writer=await self._connect_runtime()
                except (OSError,asyncio.TimeoutError,asyncio.IncompleteReadError,RuntimeProxyError):
                    raise RuntimeProxyError("Selected local SOCKS runtime unavailable") from None
                close_writer(writer); self._writers.discard(writer)
                if epoch!=self._epoch:
                    raise RuntimeProxyError("Runtime proxy start cancelled")
                server=await asyncio.start_server(self._accept,LOOPBACK,self.listen_port,start_serving=False)
                self._server=server
                bound=server.sockets[0].getsockname()[1]
                if bound==self.runtime_port or epoch!=self._epoch:
                    raise RuntimeProxyError("Local listener binding refused")
                self._endpoint=Endpoint(LOOPBACK,bound,secrets.token_urlsafe(18),secrets.token_urlsafe(32))
                self._running=True
                await server.start_serving()
                if epoch!=self._epoch:
                    raise RuntimeProxyError("Runtime proxy start cancelled")
                return self._endpoint
        except BaseException:
            await self.stop()
            raise
        finally:
            self._starting=False

    async def stop(self):
        self._epoch+=1
        async with self._lock:
            self._running=False; self._endpoint=None
            server,self._server=self._server,None
            if server: server.close()
            for writer in tuple(self._writers):
                writer.transport.abort()
            tasks=list(self._tasks)
            for task in tasks: task.cancel()
            if tasks: await asyncio.gather(*tasks,return_exceptions=True)
            self._writers.clear()
            if server: await server.wait_closed()

    def _accept(self,reader,writer):
        peer=writer.get_extra_info("peername")
        if (not self._running or not peer or peer[0]!=LOOPBACK or len(self._tasks)>=MAX_CLIENTS):
            writer.transport.abort()
            return
        self._writers.add(writer)
        task=asyncio.create_task(self._handle(reader,writer))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _local_request(self,reader,writer,endpoint):
        ver,n=await reader.readexactly(2)
        methods=await reader.readexactly(n)
        if ver!=5 or 2 not in methods:
            writer.write(b"\x05\xff"); await writer.drain(); return None
        writer.write(b"\x05\x02"); await writer.drain()
        version,ulen=await reader.readexactly(2)
        username=await reader.readexactly(ulen)
        plen=(await reader.readexactly(1))[0]
        password=await reader.readexactly(plen)
        auth=(version==1 and hmac.compare_digest(username,endpoint.username.encode())
              and hmac.compare_digest(password,endpoint.password.encode()))
        writer.write(b"\x01\x00" if auth else b"\x01\x01"); await writer.drain()
        if not auth: return None
        ver,cmd,reserved=await reader.readexactly(3)
        if ver!=5 or reserved!=0:
            writer.write(FAILED); await writer.drain(); return None
        if cmd!=1:
            writer.write(UNSUPPORTED); await writer.drain(); return None
        try:
            host,port=await read_socks_address(reader)
            host=_target(host,port)
        except (ValueError,BridgeError):
            writer.write(DENIED); await writer.drain(); return None
        return host,port

    async def _runtime_connect(self,host,port):
        reader,writer=await self._connect_runtime()
        try:
            async def request():
                # Preserve the genuine address. Hostnames are resolved ONLY by
                # the selected local runtime; this adapter does not claim to
                # verify that runtime's eventual resolved address.
                writer.write(b"\x05\x01\x00"+encode_address(host,port))
                await writer.drain()
                if await reader.readexactly(3)!=b"\x05\x00\x00":
                    raise RuntimeProxyError("Selected local runtime refused the connection")
                await read_socks_address(reader)
            await asyncio.wait_for(request(),TIMEOUT)
            return reader,writer
        except BaseException:
            close_writer(writer); self._writers.discard(writer)
            raise

    async def _handle(self,reader,writer):
        remote=None
        try:
            endpoint=self.endpoint
            if endpoint is None: return
            result=await asyncio.wait_for(self._local_request(reader,writer,endpoint),TIMEOUT)
            if result is None or endpoint is not self.endpoint: return
            host,port=result
            try:
                upstream,remote=await self._runtime_connect(host,port)
            except (OSError,asyncio.TimeoutError,asyncio.IncompleteReadError,BridgeError,RuntimeProxyError):
                writer.write(FAILED); await writer.drain(); return
            if endpoint is not self.endpoint: return
            writer.write(OK); await writer.drain()
            await asyncio.wait_for(relay(TCPStream(reader,writer),TCPStream(upstream,remote)),MAX_STREAM_SECONDS)
        except (OSError,asyncio.TimeoutError,asyncio.IncompleteReadError,BridgeError,RuntimeProxyError):
            pass
        finally:
            close_writer(writer); self._writers.discard(writer)
            if remote is not None:
                close_writer(remote); self._writers.discard(remote)

async def _main(args):
    proxy=LocalRuntimeProxy(LOOPBACK,args.runtime_port,listen_port=args.listen_port)
    try:
        endpoint=await proxy.start(confirmed=args.confirm)
        print("Local application SOCKS5 only (TCP CONNECT):",f"{endpoint.host}:{endpoint.port}",flush=True)
        print("Ephemeral listener username:",endpoint.username,flush=True)
        print("Ephemeral listener password:",endpoint.password,flush=True)
        print("Use only trusted apps; the independently managed runtime owns remote DNS/traffic. No TUN or system settings changed.",flush=True)
        await asyncio.Event().wait()
    finally: await proxy.stop()

def main(argv=None):
    p=argparse.ArgumentParser(description="Use an already-running, operator-approved local SOCKS5 runtime for selected apps only.")
    p.add_argument("--runtime-port",type=int,required=True,help="existing no-auth SOCKS5 on literal 127.0.0.1")
    p.add_argument("--listen-port",type=int,default=0,help="separate loopback app listener (default ephemeral)")
    p.add_argument("--confirm",action="store_true",help="explicitly trust this local runtime and authorize this one application proxy session")
    args=p.parse_args(argv)
    if not args.confirm: p.error("explicit --confirm required; no connection made")
    try: asyncio.run(_main(args))
    except KeyboardInterrupt: return 0
    except (RuntimeProxyError,OSError):
        print("Local runtime proxy could not start; no direct fallback attempted.",file=sys.stderr)
        return 2
    return 0

if __name__=="__main__":
    raise SystemExit(main())
