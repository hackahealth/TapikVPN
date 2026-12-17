"""Network probes. Each returns a plain dict and never raises for network failures.

Ported with changes from FilterNet (https://github.com/v7lthronyx1/filternet, MIT, Aiden Azad):
filternet/dns_raw.py, filternet/dpi.py, filternet/fastly.py, filternet/net_os.py.
Sockets come from a `Net`, so probes can be bound to the physical interface (measure the raw ISP
path while a VPN is up) and tests can point every probe at loopback servers.
"""

import http.client
import ipaddress
import json
import os
import platform
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.parse

from . import wire


def _ms(start):
    return round((time.monotonic() - start) * 1000.0, 2)


def _err(error):
    """Short, stable error text (no stack, no local addresses)."""
    if isinstance(error, socket.timeout) or isinstance(error, TimeoutError):
        return "timeout"
    if isinstance(error, ConnectionResetError):
        return "connection reset"
    if isinstance(error, ConnectionRefusedError):
        return "connection refused"
    if isinstance(error, ssl.SSLError):
        return f"tls: {error.reason or error.__class__.__name__}"
    if isinstance(error, OSError) and error.errno:
        return f"{error.__class__.__name__} errno {error.errno}"
    return f"{error.__class__.__name__}: {error}"[:160]


class Net:
    """Creates sockets; optionally bound to an interface (Linux) or a source address."""

    def __init__(self, iface=None, source_ip=None):
        self.iface = iface or None
        self.source_ip = source_ip or None

    @staticmethod
    def family(ip):
        return socket.AF_INET6 if ipaddress.ip_address(ip).version == 6 else socket.AF_INET

    def _bind(self, sock):
        if self.iface and hasattr(socket, "SO_BINDTODEVICE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.iface.encode() + b"\x00")
        elif self.source_ip:
            sock.bind((self.source_ip, 0))

    def tcp(self, ip, port, timeout):
        sock = socket.socket(self.family(ip), socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout)
            self._bind(sock)
            sock.connect((ip, port))
            return sock
        except BaseException:
            sock.close()
            raise

    def udp(self, ip, timeout):
        sock = socket.socket(self.family(ip), socket.SOCK_DGRAM)
        try:
            sock.settimeout(timeout)
            self._bind(sock)
            return sock
        except BaseException:
            sock.close()
            raise


def _recv_exact(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise EOFError("short read")
        data += chunk
    return data


# --------------------------------------------------------------------------- DNS

def dns_query(net, server, name, qtype=wire.QTYPE_A, port=53, proto="udp", timeout=2.0):
    res = {"ok": False, "ips": [], "https_rr": 0, "rcode": None, "ms": None, "error": None}
    txid = struct.unpack("!H", os.urandom(2))[0]
    packet = wire.build_dns_query(name, qtype, txid=txid)
    start = time.monotonic()
    sock = None
    try:
        if proto == "udp":
            sock = net.udp(server, timeout)
            sock.sendto(packet, (server, port))
            deadline = start + timeout
            while True:                              # ignore stray datagrams with another id
                sock.settimeout(max(0.05, deadline - time.monotonic()))
                reply, _ = sock.recvfrom(4096)
                parsed = wire.parse_dns_reply(reply, txid)
                if parsed["ok"] or time.monotonic() >= deadline:
                    break
        else:
            sock = net.tcp(server, port, timeout)
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            size = struct.unpack("!H", _recv_exact(sock, 2))[0]
            parsed = wire.parse_dns_reply(_recv_exact(sock, size), txid)
        res["ms"] = _ms(start)
        if not parsed["ok"]:
            res["error"] = "bad reply"
            return res
        res.update(parsed)
    except Exception as error:
        res["error"] = _err(error)
        res["ms"] = _ms(start)
    finally:
        if sock:
            sock.close()
    return res


# --------------------------------------------------------------------------- HTTP(S) to a pinned IP

class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, net, ip, host, port, timeout):
        super().__init__(host, port=port, timeout=timeout)
        self._net, self._ip = net, ip

    def connect(self):
        self.sock = self._net.tcp(self._ip, self.port, self.timeout)


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, net, ip, host, port, timeout, verify):
        context = ssl.create_default_context()
        if not verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._net, self._ip, self._ctx = net, ip, context

    def connect(self):
        sock = self._net.tcp(self._ip, self.port, self.timeout)
        self.sock = self._ctx.wrap_socket(sock, server_hostname=self.host)


def fetch(net, ip, host, path, port=None, https=True, headers=None, timeout=5.0, verify=True,
          max_bytes=1 << 20):
    """GET `path` from `ip` with Host/SNI `host`; reads at most max_bytes. Partial bodies count."""
    port = port or (443 if https else 80)
    res = {"ok": False, "status": None, "bytes": 0, "mbps": 0.0, "seconds": None, "body": b"", "error": None}
    conn = (_PinnedHTTPS(net, ip, host, port, timeout, verify) if https
            else _PinnedHTTP(net, ip, host, port, timeout))
    chunks, got = [], 0
    start = time.monotonic()
    try:
        conn.request("GET", path, headers={"User-Agent": "TapikVPN-doctor", "Connection": "close",
                                           **(headers or {})})
        resp = conn.getresponse()
        res["status"] = resp.status
        while got < max_bytes:
            chunk = resp.read1(min(16384, max_bytes - got))         # keep what arrived before a stall
            if not chunk:
                break
            chunks.append(chunk)
            got += len(chunk)
        res["ok"] = 200 <= resp.status < 400
    except Exception as error:
        res["error"] = _err(error)
    finally:
        conn.close()
        elapsed = max(0.001, time.monotonic() - start)
        res["body"] = b"".join(chunks)
        res["bytes"] = got
        res["seconds"] = round(elapsed, 3)
        res["mbps"] = round(got * 8 / elapsed / 1e6, 3)
    return res


def doh_query(net, ip, host, name, timeout=4.0, verify=True, port=443):
    """DNS JSON over HTTPS to `ip` with SNI `host` (host may be the IP itself: bare-IP DoH)."""
    path = f"/dns-query?name={urllib.parse.quote(name)}&type=A"
    r = fetch(net, ip, host, path, port=port, headers={"Accept": "application/dns-json"}, timeout=timeout,
              verify=verify, max_bytes=65536)
    out = {"ok": False, "status": r["status"], "ips": [], "ms": round(r["seconds"] * 1000, 2), "error": r["error"]}
    if r["status"] == 200:
        try:
            data = json.loads(r["body"].decode("utf-8", "replace"))
            out["ips"] = [a["data"] for a in data.get("Answer", []) if a.get("type") == 1]
            out["ok"] = True
        except (ValueError, KeyError, TypeError):
            out["error"] = "bad DoH JSON"
    elif r["status"] and not out["error"]:
        out["error"] = f"HTTP {r['status']}"
    return out


# --------------------------------------------------------------------------- TCP / TLS

def tcp_port(net, ip, port, timeout=2.5):
    start = time.monotonic()
    try:
        net.tcp(ip, port, timeout).close()
        return {"ok": True, "ms": _ms(start), "error": None}
    except Exception as error:
        return {"ok": False, "ms": _ms(start), "error": _err(error)}


def tls_probe(net, ip, sni, mode="normal", port=443, timeout=3.2):
    """Send a hand-made ClientHello (optionally split) and classify the first bytes back.
    ok means a ServerHello came back; TCP_RST_INJECTED after a ClientHello is the DPI signature."""
    res = {"ok": False, "outcome": None, "tcp_ms": None, "tls_ms": None, "error": None, "mode": mode}
    start = time.monotonic()
    sock = None
    try:
        sock = net.tcp(ip, port, timeout)
        res["tcp_ms"] = _ms(start)
        if mode == "split_2b":
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        hello = wire.hello_for_mode(sni, mode)
        sent = time.monotonic()
        for data, delay in wire.segments_for_mode(hello, sni, mode):
            sock.sendall(data)
            if delay:
                time.sleep(delay)
        reply = sock.recv(4096)
        res["tls_ms"] = _ms(sent)
        res["outcome"] = wire.classify_tls_reply(reply)
        res["ok"] = res["outcome"] == "TLS_SERVER_HELLO"
    except ConnectionResetError as error:
        res["outcome"] = "TCP_RST_INJECTED" if res["tcp_ms"] is not None else "TCP_RST"
        res["error"] = _err(error)
    except (socket.timeout, TimeoutError) as error:
        res["outcome"] = "TCP_TIMEOUT" if res["tcp_ms"] is None else "TLS_TIMEOUT"
        res["error"] = _err(error)
    except OSError as error:
        res["outcome"] = f"OS_ERROR_{error.errno}"
        res["error"] = _err(error)
    finally:
        if sock:
            sock.close()
    return res


def tls_handshake(net, ip, sni, port=443, timeout=3.0, verify=False):
    """Full TLS handshake with the system TLS stack (DoT and Bridge reachability)."""
    res = {"tcp_ok": False, "tls_ok": False, "ms": None, "error": None, "version": None}
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    start = time.monotonic()
    sock = None
    try:
        sock = net.tcp(ip, port, timeout)
        res["tcp_ok"] = True
        sock = context.wrap_socket(sock, server_hostname=sni)
        res["tls_ok"] = True
        res["version"] = sock.version()
    except Exception as error:
        res["error"] = _err(error)
    finally:
        res["ms"] = _ms(start)
        if sock:
            sock.close()
    return res


def http_block_probe(net, ip, host, signatures, timeout=2.5, port=80):
    """Plain HTTP GET; finds operator block pages by their signatures."""
    res = {"ok": False, "status": None, "block": None, "error": None}
    sock = None
    try:
        sock = net.tcp(ip, port, timeout)
        sock.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
                     .encode("ascii"))
        raw = sock.recv(8192).decode("latin1", "replace")
        parts = raw.split("\r\n", 1)[0].split(" ", 2)
        if len(parts) >= 2 and parts[1].isdigit():
            res["status"] = int(parts[1])
            res["ok"] = True
        low = raw.lower()
        hit = next((s for s in signatures if s.lower() in low), None)
        if hit:
            res["block"] = f"BLOCKPAGE_{hit.upper()}"
    except ConnectionResetError as error:
        res["block"] = "TCP_RST_ON_HTTP"
        res["error"] = _err(error)
    except Exception as error:
        res["error"] = _err(error)
    finally:
        if sock:
            sock.close()
    return res


# --------------------------------------------------------------------------- UDP

def quic_probe(net, ip, sni, alpn=b"h3", port=443, timeout=2.5):
    start = time.monotonic()
    sock = None
    try:
        packet = wire.build_quic_initial(sni, alpn)
        sock = net.udp(ip, timeout)
        sock.sendto(packet, (ip, port))
        data, _ = sock.recvfrom(4096)
        return {"ok": bool(data), "bytes": len(data), "ms": _ms(start), "error": None}
    except Exception as error:
        return {"ok": False, "bytes": 0, "ms": _ms(start), "error": _err(error)}
    finally:
        if sock:
            sock.close()


def ntp_probe(net, ip, timeout=2.2, port=123):
    start = time.monotonic()
    sock = None
    try:
        sock = net.udp(ip, timeout)
        sock.sendto(b"\x1b" + b"\x00" * 47, (ip, port))
        data, _ = sock.recvfrom(512)
        return {"ok": len(data) >= 48, "ms": _ms(start), "error": None}
    except Exception as error:
        return {"ok": False, "ms": _ms(start), "error": _err(error)}
    finally:
        if sock:
            sock.close()


# --------------------------------------------------------------------------- CDN stalls and path MTU

def cdn_stall_probe(net, ip, host, path, want_bytes, stages, https=False, timeout=8.0, port=None):
    """Ranged download; `stages` is [[limit_bytes, name], ...] ascending. complete == got want_bytes."""
    r = fetch(net, ip, host, path, port=port, https=https, headers={"Range": f"bytes=0-{want_bytes - 1}"},
              timeout=timeout, verify=https, max_bytes=want_bytes)
    complete = r["status"] in (200, 206) and r["bytes"] >= want_bytes
    stage = "ok"
    if not complete:
        stage = "partial"
        for limit, name in stages:
            if r["bytes"] < limit:
                stage = name
                break
    return {"ok": complete, "status": r["status"], "bytes": r["bytes"], "mbps": r["mbps"],
            "stage": stage, "error": r["error"] or (None if complete else f"stopped at {r['bytes']} B")}


def ping_df_command(target, payload, source=None, system=None):
    system = system or platform.system().lower()
    if system.startswith("win"):
        cmd = ["ping", "-n", "1", "-f", "-l", str(payload), "-w", "2000"] + (["-S", source] if source else [])
    elif system == "darwin":
        cmd = ["ping", "-n", "-D", "-s", str(payload), "-c", "1", "-W", "2000"] + (["-S", source] if source else [])
    else:
        cmd = ["ping", "-n", "-M", "do", "-s", str(payload), "-c", "1", "-W", "2"] + (["-I", source] if source else [])
    return cmd + [target]


def pmtu_probe(target, payloads, source=None, runner=subprocess.run):
    """Largest ICMP payload (from `payloads`, any order) that passes with Don't Fragment.
    path MTU = payload + 28 (IPv4 + ICMP headers)."""
    passed, tried = None, []
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
    for size in sorted(payloads, reverse=True):
        try:
            p = runner(ping_df_command(target, size, source), capture_output=True, text=True, timeout=6,
                       creationflags=flags)
            ok = p.returncode == 0 and "ttl=" in (p.stdout or "").lower()
        except (OSError, subprocess.SubprocessError):
            ok = False
        tried.append({"payload": size, "ok": ok})
        if ok:
            passed = size
            break
    return {"ok": passed is not None, "payload": passed, "mtu": passed + 28 if passed else None, "tried": tried,
            "error": None if passed else "no size passed"}


# --------------------------------------------------------------------------- latency tiers

def default_gateway(system=None, runner=subprocess.run, route_file="/proc/net/route"):
    """IPv4 default gateway, or None."""
    system = system or platform.system().lower()
    try:
        if system.startswith("win"):
            p = runner(["route", "print", "0.0.0.0"], capture_output=True, text=True, timeout=5,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            for line in (p.stdout or "").splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    try:
                        ipaddress.IPv4Address(parts[2])
                        return parts[2]
                    except ValueError:
                        continue
            return None
        with open(route_file, encoding="ascii") as f:
            for line in f.readlines()[1:]:
                fields = line.split()
                if len(fields) >= 3 and fields[1] == "00000000" and fields[2] != "00000000":
                    return socket.inet_ntoa(bytes.fromhex(fields[2])[::-1])
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return None


def tcp_burst(net, ip, port, count=5, timeout=2.0, accept_refused=False, pause=0.06):
    """TCP connect times as a latency/loss probe (no ICMP needed). A quick refusal still proves the
    host answered (used for a home router that has no web server)."""
    samples, last_error = [], None
    for _ in range(count):
        start = time.monotonic()
        try:
            net.tcp(ip, port, timeout).close()
            samples.append(_ms(start))
        except ConnectionRefusedError as error:
            rtt = _ms(start)
            if accept_refused and rtt < 60:
                samples.append(rtt)
            else:
                last_error = _err(error)
        except Exception as error:
            last_error = _err(error)
        time.sleep(pause)
    res = {"ok": bool(samples), "sent": count, "received": len(samples),
           "loss_pct": round(100.0 * (count - len(samples)) / count, 1) if count else 100.0,
           "p50_ms": None, "jitter_ms": None, "error": None if samples else last_error}
    if samples:
        ordered = sorted(samples)
        mid = len(ordered) // 2
        res["p50_ms"] = round(ordered[mid] if len(ordered) % 2 else (ordered[mid - 1] + ordered[mid]) / 2, 2)
        if len(samples) > 1:
            mean = sum(samples) / len(samples)
            res["jitter_ms"] = round((sum((s - mean) ** 2 for s in samples) / (len(samples) - 1)) ** 0.5, 2)
        else:
            res["jitter_ms"] = 0.0
    return res
