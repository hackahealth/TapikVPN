"""Throughput probes for the doctor (roadmap phase 3).

- download with 1 stream and with N streams: when N streams are much faster than one, the ISP
  shapes each flow (a single tunnel connection will be slow; a multiplexed one helps little,
  several parallel connections help);
- adaptive upload: the POST body grows until one request takes long enough to measure;
- the same download through a SOCKS5 proxy (the local Tapik client, 127.0.0.1:10808), so the user
  sees whether the raw path or the Bridge is the bottleneck.

Only the URLs in targets.json ("speed") are used. Plain sockets, no third-party packages.
Idea from FilterNet's speed test (https://github.com/v7lthronyx1/filternet, MIT, Aiden Azad).
"""

import socket
import ssl
import struct
import threading
import time
import urllib.parse

CHUNK = 64 * 1024
UA = "tapik-doctor"


class Direct:
    """Opens TCP connections on the raw path (optionally bound like probes.Net)."""

    def __init__(self, net=None, pinned=None):
        self.net = net
        self.pinned = pinned or {}          # host -> ip, to skip a poisoned system resolver

    def open(self, host, port, timeout):
        ip = self.pinned.get(host)
        if not ip:
            ip = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0][4][0]
        if self.net is not None:
            return self.net.tcp(ip, port, timeout)
        return socket.create_connection((ip, port), timeout)

    def describe(self):
        return "raw"


class Socks5:
    """CONNECT through a SOCKS5 proxy (the host name is sent to the proxy, so DNS goes through it)."""

    def __init__(self, host="127.0.0.1", port=10808, username=None, password=None):
        self.host, self.port = host, int(port)
        self.username, self.password = username, password

    @classmethod
    def from_url(cls, url):
        """socks5://[user:pass@]host:port (socks5h:// is accepted too)."""
        if "://" not in url:
            url = "socks5://" + url
        p = urllib.parse.urlsplit(url)
        if p.scheme not in ("socks5", "socks5h"):
            raise ValueError("only socks5:// proxies are supported")
        return cls(p.hostname or "127.0.0.1", p.port or 10808,
                   urllib.parse.unquote(p.username) if p.username else None,
                   urllib.parse.unquote(p.password) if p.password else None)

    def open(self, host, port, timeout):
        sock = socket.create_connection((self.host, self.port), timeout)
        try:
            methods = b"\x00\x02" if self.username is not None else b"\x00"
            sock.sendall(b"\x05" + bytes([len(methods)]) + methods)
            ver, method = _recv_exact(sock, 2)
            if ver != 5 or method == 0xFF:
                raise ConnectionError("SOCKS5 proxy refused the auth methods")
            if method == 2:
                user = (self.username or "").encode()
                pw = (self.password or "").encode()
                sock.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(pw)]) + pw)
                if _recv_exact(sock, 2)[1] != 0:
                    raise ConnectionError("SOCKS5 login failed")
            name = host.encode("idna")
            sock.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack("!H", port))
            head = _recv_exact(sock, 4)
            if head[1] != 0:
                raise ConnectionError(f"SOCKS5 CONNECT failed (code {head[1]})")
            atyp = head[3]
            skip = {1: 4, 4: 16}.get(atyp)
            if skip is None:
                skip = _recv_exact(sock, 1)[0]
            _recv_exact(sock, skip + 2)
            return sock
        except BaseException:
            sock.close()
            raise

    def describe(self):
        return f"socks5 {self.host}:{self.port}"


def _recv_exact(sock, size):
    data = b""
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise ConnectionError("connection closed")
        data += part
    return data


def _connect(connector, url, timeout):
    p = urllib.parse.urlsplit(url)
    https = p.scheme == "https"
    port = p.port or (443 if https else 80)
    sock = connector.open(p.hostname, port, timeout)
    if https:
        ctx = ssl.create_default_context()
        try:
            sock = ctx.wrap_socket(sock, server_hostname=p.hostname)
        except BaseException:
            sock.close()
            raise
    path = (p.path or "/") + (("?" + p.query) if p.query else "")
    host = p.hostname if p.port is None else f"{p.hostname}:{p.port}"
    return sock, path, host


def _read_head(sock):
    buf = b""
    while b"\r\n\r\n" not in buf:
        part = sock.recv(4096)
        if not part:
            raise ConnectionError("closed before the HTTP header")
        buf += part
        if len(buf) > 65536:
            raise ConnectionError("HTTP header too long")
    head, _, rest = buf.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0].decode("latin-1")
    parts = status_line.split()
    code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    return code, rest


class _Counter:
    def __init__(self):
        self.lock = threading.Lock()
        self.bytes = 0
        self.errors = []

    def add(self, n):
        with self.lock:
            self.bytes += n


def _download_worker(connector, url, deadline, counter, timeout, measure_from):
    while time.monotonic() < deadline:
        try:
            sock, path, host = _connect(connector, url, timeout)
        except Exception as error:
            counter.errors.append(f"{error.__class__.__name__}: {error}")
            return
        try:
            sock.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {UA}\r\n"
                          "Accept-Encoding: identity\r\nConnection: close\r\n\r\n").encode())
            code, rest = _read_head(sock)
            if code not in (200, 206):
                counter.errors.append(f"HTTP {code}")
                return
            if time.monotonic() >= measure_from:
                counter.add(len(rest))
            while True:
                now = time.monotonic()
                if now >= deadline:
                    return
                sock.settimeout(max(0.05, min(timeout, deadline - now)))
                try:
                    part = sock.recv(CHUNK)
                except socket.timeout:
                    if time.monotonic() >= deadline:
                        return
                    raise
                if not part:
                    break                       # body done: fetch again until the time is up
                if time.monotonic() >= measure_from:
                    counter.add(len(part))
        except Exception as error:
            counter.errors.append(f"{error.__class__.__name__}: {error}")
            return
        finally:
            sock.close()


def download(connector, url, streams=1, seconds=5.0, timeout=6.0, warmup=0.0):
    """Download `url` with `streams` parallel connections for `seconds`; the first `warmup`
    seconds are not counted (TCP slow start). Returns {ok, mbps, bytes, seconds, streams, error}."""
    counter = _Counter()
    start = time.monotonic()
    measure_from = start + warmup
    deadline = start + warmup + seconds
    workers = [threading.Thread(target=_download_worker, daemon=True,
                                args=(connector, url, deadline, counter, timeout, measure_from))
               for _ in range(max(1, int(streams)))]
    for w in workers:
        w.start()
    for w in workers:
        w.join(seconds + warmup + timeout + 2)
    spent = max(1e-6, min(time.monotonic(), deadline) - measure_from)
    mbps = counter.bytes * 8 / spent / 1e6
    return {"ok": counter.bytes > 0, "streams": len(workers), "bytes": counter.bytes,
            "seconds": round(spent, 2), "mbps": round(mbps, 2),
            "error": None if counter.bytes else (counter.errors[0] if counter.errors else "no data")}


def _post(connector, url, size, timeout, deadline):
    sock, path, host = _connect(connector, url, timeout)
    sent = 0
    try:
        sock.sendall((f"POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {UA}\r\n"
                      f"Content-Type: application/octet-stream\r\nContent-Length: {size}\r\n"
                      "Connection: close\r\n\r\n").encode())
        block = b"\0" * CHUNK
        while sent < size:
            if time.monotonic() >= deadline:
                return sent, None
            n = min(CHUNK, size - sent)
            sock.sendall(block[:n])
            sent += n
        code, _ = _read_head(sock)
        return sent, code
    finally:
        sock.close()


def upload(connector, url, seconds=4.0, start_size=128 * 1024, max_size=32 * 1024 * 1024,
           timeout=6.0, target_request=0.6):
    """Adaptive upload: double the POST size while a request is shorter than `target_request`
    seconds, until `seconds` are used. Returns {ok, mbps, bytes, seconds, requests, error}."""
    start = time.monotonic()
    deadline = start + seconds
    size, total, requests, error = start_size, 0, 0, None
    while time.monotonic() < deadline:
        t0 = time.monotonic()
        try:
            sent, code = _post(connector, url, size, timeout, deadline)
        except Exception as exc:
            error = f"{exc.__class__.__name__}: {exc}"
            break
        total += sent
        requests += 1
        if code is not None and not 200 <= code < 300:
            error = f"HTTP {code}"
            break
        if time.monotonic() - t0 < target_request:
            size = min(max_size, size * 2)
    spent = max(1e-6, min(time.monotonic(), deadline) - start)
    return {"ok": total > 0 and error is None, "bytes": total,
            "seconds": round(spent, 2), "mbps": round(total * 8 / spent / 1e6, 2),
            "requests": requests, "error": error}


def per_flow_throttled(single, multi, ratio=1.8, floor_mbps=0.2):
    """True when N streams are clearly faster than one: the network shapes each connection."""
    if not (single.get("ok") and multi.get("ok")):
        return False
    return multi["mbps"] >= max(floor_mbps, single["mbps"] * ratio)


def measure(connector, spec, streams=4, seconds=4.0, warmup=0.5, with_upload=None):
    """One row: 1 stream, N streams and (optionally) upload for one target spec."""
    single = download(connector, spec["url"], 1, seconds, warmup=warmup)
    multi = (download(connector, spec["url"], streams, seconds, warmup=warmup)
             if single["ok"] else {"ok": False, "mbps": 0.0, "error": "skipped"})
    row = {"label": spec.get("label", spec["url"]), "path": connector.describe(),
           "single": single, "multi": multi, "streams": streams,
           "throttled": per_flow_throttled(single, multi)}
    if with_upload:
        row["upload"] = upload(connector, with_upload, seconds)
    return row
