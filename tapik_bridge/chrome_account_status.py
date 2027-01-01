"""Opt-in Linux native messaging account inspector; never controls traffic.

Only the local user can talk to the companion. No HTTP server, credentials,
profile path, arbitrary endpoint, route command or host registration in the API.
"""
import asyncio
import copy
import json
import os
import re
import socket
import struct
import sys
import time

from .protocol import BridgeError

MAX = 32768
ROUTE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
KINDS = ("direct", "socks5", "tor")


def project(info):
    """Positive field selection only. Missing is not unlimited; zero is valid."""
    if type(info) is not dict or not {"remaining_bytes", "days_remaining"} <= info.keys():
        raise ValueError("unsupported account")
    a = {}
    for k in ("remaining_bytes", "days_remaining"):
        v = info[k]
        if v is not None and (type(v) is not int or not 0 <= v < 2**53):
            raise ValueError("bad account limit")
        a[k] = v
    c = info.get("route_catalog")
    if (type(c) is not dict or type(c.get("version")) is not int or c["version"] != 1
            or type(c.get("bridge_default_allowed")) is not bool or type(c.get("smart_dns_choice")) is not bool
            or type(c.get("routes")) is not list or len(c["routes"]) > 64):
        raise ValueError("unsupported catalog")
    out = []
    seen = set()
    for r in c["routes"]:
        if (type(r) is not dict or type(r.get("id")) is not str or not ROUTE.fullmatch(r["id"])
                or r["id"] == "block" or r["id"] in seen or r.get("kind") not in KINDS
                or type(r.get("available")) is not bool
                or r.get("transport") not in ("tcp-ip-only", "tcp-ip-tor-domain")):
            raise ValueError("bad route")
        seen.add(r["id"])
        row = {k:r[k] for k in ("id","kind","available","transport")}
        if "provider" in r and r["provider"] == "openvpn-sidecar" and r["kind"] == "socks5":
            row["provider"] = r["provider"]
        if r.get("health") in ("ready","unknown","unavailable"):
            row["health"] = r["health"]
        out.append(row)
    a["route_catalog"] = {"version":1,"bridge_default_allowed":c["bridge_default_allowed"],
                          "smart_dns_choice":c["smart_dns_choice"],"routes":out}
    return a


def _address(port):
    if not sys.platform.startswith("linux") or type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("unsupported port or platform")
    return f"\0tapik.chrome-account.v1.{os.geteuid()}.{port}"


def _same_user(sock):
    return struct.unpack("3i",sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1] == os.geteuid()


class LiveAccount:
    """Only a fresh successful PING on the same still-live MUX account qualifies."""
    def __init__(self, client):
        self.client = client
        self.cached, self.cached_mux, self.next_poll = None, None, 0.
        self.lock = asyncio.Lock()

    async def snapshot(self):
        client = self.client
        mux, listener = client._mux, client._socks_server
        if (not client.connected or not listener or not listener.is_serving()
                or not client.use_mux or not client.use_tls or not client.domain
                or not any(s.getsockname()[:2] == ("127.0.0.1",client.listen_port)
                           for s in listener.sockets or ()) or self.lock.locked()):
            return None
        async with self.lock:
            if time.monotonic() >= self.next_poll or self.cached_mux is not mux:
                self.cached = None
                self.cached_mux = mux
                self.next_poll = time.monotonic() + 5
                # A separate one-shot authenticated PING: never reuse previously
                # cached account data or modify the traffic client's state.
                probe = copy.copy(client)
                probe.account_info = {}
                info = await asyncio.wait_for(probe.ping(),5)
                if not client.connected or client._mux is not mux or not listener.is_serving():
                    return None
                self.cached = dict(project(info), observed_at=int(time.time()))
            return self.cached


async def start_status(client):
    """Call in the running BridgeClient event loop, after local SOCKS bind."""
    address = _address(client.listen_port)
    if client.listen_host != "127.0.0.1" or not client.use_tls or not client.use_mux or not client.domain:
        raise ValueError("Chrome account inspection requires IPv4 loopback and CA-verified TLS/MUX")
    source = LiveAccount(client)

    async def inspect(reader, writer):
        try:
            if not _same_user(writer.get_extra_info("socket")):
                return
            result = await source.snapshot()
            if result:
                payload = json.dumps(result, separators=(",",":")).encode()
                if len(payload) <= MAX:
                    writer.write(payload)
                    await asyncio.wait_for(writer.drain(),1)
        except (OSError, ValueError, RuntimeError, TimeoutError, BridgeError):
            pass
        finally:
            writer.close()

    return await asyncio.start_unix_server(inspect, address, backlog=4)


def _readn(reader,n):
    data = bytearray()
    while len(data) < n:
        piece = reader.read(n-len(data))
        if not piece:
            raise ValueError("short message")
        data.extend(piece)
    return bytes(data)


def native(argv, stdin, stdout):
    """One request per Chrome sendNativeMessage process; fixed launcher identity."""
    allowed = os.environ.get("TAPIK_CHROME_EXTENSION_ID","")
    if not re.fullmatch(r"[a-p]{32}",allowed) or argv[:1] != [f"chrome-extension://{allowed}/"]:
        return 1
    try:
        size, = struct.unpack("=I", _readn(stdin,4))
        if not 1 <= size <= MAX:
            return 1
        req = json.loads(_readn(stdin,size))
        if isinstance(req,dict) and req.get("action") in ("inspect_service_policy","stage_service_policy"):
            from .chrome_service_policy import native_call
            result = json.dumps(native_call(req),separators=(",",":"),ensure_ascii=False).encode()
            if len(result) > MAX:
                return 1
            stdout.write(struct.pack("=I",len(result))+result)
            stdout.flush()
            return 0
        if (size > 256 or type(req) is not dict or set(req) != {"version","action","port","nonce"}
                or type(req["version"]) is not int or req["version"] != 1 or req["action"] != "inspect_account"
                or type(req["nonce"]) is not str or not re.fullmatch("[0-9a-f]{32}",req["nonce"])):
            return 1
        addr = _address(req["port"])
        reply = {"version":1,"nonce":req["nonce"],"port":req["port"],"status":"unavailable"}
        try:
            with socket.socket(socket.AF_UNIX) as s:
                s.settimeout(6)
                s.connect(addr)
                if not _same_user(s):
                    raise ValueError("wrong companion")
                with s.makefile("rb") as f:
                    raw = f.read(MAX+1)
                if len(raw) > MAX:
                    raise ValueError("oversized")
            value = json.loads(raw)
            account = project(value)
            observed = value.get("observed_at")
            if type(observed) is int and 0 <= int(time.time())-observed <= 15:
                reply.update(status="snapshot",observed_at=observed,account=account)
        except (ValueError,OSError,TypeError):
            pass
        body = json.dumps(reply, separators=(",",":")).encode()
        stdout.write(struct.pack("=I",len(body))+body)
        stdout.flush()
        return 0
    except (ValueError, OSError, TypeError, UnicodeError):
        return 1


if __name__ == "__main__":
    sys.exit(native(sys.argv[1:],sys.stdin.buffer,sys.stdout.buffer))
