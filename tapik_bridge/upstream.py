"""Ways out of the bridge ("upstreams") and which traffic takes which one.

The bridge application itself can leave through another VPN (double VPN): Tor, a SOCKS5/HTTP
proxy, or any VLESS/VMess/Trojan/Shadowsocks/Hysteria2/TUIC/WireGuard link (run by a private
sing-box process with only a local SOCKS5 port and no TUN). Only the bridge's own outgoing
connections use it; the server's routing table is never touched, so SSH and the clients'
connections to the bridge keep working.

Config (bridge_server.json):
    "upstreams": [
        {"name": "tor", "type": "tor"},
        {"name": "warp", "type": "link", "link": "<WireGuard config or vless://... link>"},
        {"name": "office", "type": "socks5", "server": "1.2.3.4", "port": 1080,
         "username": "", "password": "", "udp": true},
        {"name": "corp", "type": "http", "server": "proxy.example", "port": 3128}
    ],
    "route_rules": [
        {"services": ["ai"], "domains": ["gemini.google.com"], "ip_cidr": [], "users": [], "upstream": "tor"}
    ],
    "default_upstream": "direct"
Users may have "upstream": "<name>" (their default instead of default_upstream).
Special names: "direct" (the server's own internet) and "block".
"""

import asyncio
import base64
import ipaddress
import json
import logging
import os
import socket
import struct
import subprocess
import sys
import time

from . import binaries
from .links import LinkError, describe, is_endpoint, link_to_outbound
from .routing import SERVICE_GROUPS

log = logging.getLogger("tapik-bridge")

DIRECT = "direct"
BLOCK = "block"
UPSTREAM_TYPES = ("tor", "link", "socks5", "http", "singbox")
SNIFF_TIMEOUT = 0.3
CONNECT_TIMEOUT = 15
TOR_CONNECT_TIMEOUT = 40
TOR_DEFAULT_PORT = 19050


class UpstreamError(Exception):
    pass


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _port_open(port, host="127.0.0.1"):
    try:
        with socket.create_connection((host, port), timeout=0.5):
            return True
    except OSError:
        return False


# ---------------------------------------------------------------- sniffing
def sniff_host(data):
    """Server name from the first bytes of a connection: TLS ClientHello SNI or HTTP Host."""
    if not data:
        return None
    if data[0] == 0x16 and len(data) > 43:
        return _tls_sni(data)
    head = data[:2048]
    if head[:8].split(b" ")[0] in (b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"PATCH", b"CONNECT"):
        for line in head.split(b"\r\n")[1:]:
            if not line:
                break
            if line[:5].lower() == b"host:":
                host = line[5:].strip().decode("latin-1")
                if host.startswith("["):
                    return host[1:host.find("]")] or None
                return host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    return None


def tls_needs_more(data):
    """True when data starts a TLS handshake record that is not complete yet."""
    return len(data) >= 5 and data[0] == 0x16 and len(data) < 5 + struct.unpack(">H", data[3:5])[0]


def _tls_sni(data):
    try:
        pos = 5 + 4 + 2 + 32          # record header, handshake header, version, random
        if data[5] != 1:
            return None
        pos += 1 + data[pos]          # session id
        pos += 2 + struct.unpack(">H", data[pos:pos + 2])[0]   # cipher suites
        pos += 1 + data[pos]          # compression
        end = pos + 2 + struct.unpack(">H", data[pos:pos + 2])[0]
        pos += 2
        while pos + 4 <= min(end, len(data)):
            ext_type, ext_len = struct.unpack(">HH", data[pos:pos + 4])
            pos += 4
            if ext_type == 0:
                body = data[pos:pos + ext_len]
                name_len = struct.unpack(">H", body[3:5])[0]
                return body[5:5 + name_len].decode("ascii", errors="ignore") or None
            pos += ext_len
    except (IndexError, struct.error):
        return None
    return None


class PeekStream:
    """Wraps a client stream so its first bytes can be looked at before the target is chosen."""

    def __init__(self, inner):
        self.inner = inner
        self._pending = None
        self._buffer = b""
        self._eof = False

    async def peek(self, timeout=SNIFF_TIMEOUT):
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            if self._pending is None:
                self._pending = asyncio.ensure_future(self.inner.read())
            done, _ = await asyncio.wait([self._pending], timeout=remaining)
            if not done:
                break
            task, self._pending = self._pending, None
            data = task.result()
            if not data:
                self._eof = True
                break
            self._buffer += data
            if not tls_needs_more(self._buffer) or len(self._buffer) > 16384:
                break
        return self._buffer

    async def read(self):
        if self._buffer:
            data, self._buffer = self._buffer, b""
            return data
        if self._pending is not None:
            task, self._pending = self._pending, None
            return await task
        if self._eof:
            return b""
        return await self.inner.read()

    async def write(self, data):
        await self.inner.write(data)

    def close(self):
        if self._pending is not None:
            self._pending.cancel()
        self.inner.close()

    def __getattr__(self, name):
        return getattr(self.inner, name)


# ---------------------------------------------------------------- SOCKS5 / HTTP CONNECT
def _socks_addr(host, port):
    try:
        ip = ipaddress.ip_address(host)
        if ip.version == 4:
            return b"\x01" + ip.packed + struct.pack(">H", port)
        return b"\x04" + ip.packed + struct.pack(">H", port)
    except ValueError:
        name = host.encode("idna")
        return b"\x03" + bytes([len(name)]) + name + struct.pack(">H", port)


async def _read_socks_addr(reader):
    atyp = (await reader.readexactly(1))[0]
    if atyp == 1:
        host = socket.inet_ntoa(await reader.readexactly(4))
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
    elif atyp == 3:
        host = (await reader.readexactly((await reader.readexactly(1))[0])).decode("idna")
    else:
        raise UpstreamError("bad SOCKS5 address")
    port = struct.unpack(">H", await reader.readexactly(2))[0]
    return host, port


def _parse_socks_udp(data):
    if len(data) < 10 or data[2] != 0:
        return None
    atyp, pos = data[3], 4
    if atyp == 1:
        host, pos = socket.inet_ntoa(data[4:8]), 8
    elif atyp == 4:
        host, pos = socket.inet_ntop(socket.AF_INET6, data[4:20]), 20
    elif atyp == 3:
        n = data[4]
        host, pos = data[5:5 + n].decode("idna", errors="replace"), 5 + n
    else:
        return None
    port = struct.unpack(">H", data[pos:pos + 2])[0]
    return host, port, data[pos + 2:]


async def socks5_handshake(reader, writer, username="", password="", command=1, host="0.0.0.0", port=0):
    methods = b"\x00\x02" if username else b"\x00"
    writer.write(b"\x05" + bytes([len(methods)]) + methods)
    await writer.drain()
    ver, method = await reader.readexactly(2)
    if method == 2:
        u, p = username.encode(), password.encode()
        writer.write(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
        await writer.drain()
        if (await reader.readexactly(2))[1] != 0:
            raise UpstreamError("the upstream proxy refused the username/password")
    elif method != 0:
        raise UpstreamError("the upstream proxy wants an unsupported login")
    writer.write(b"\x05" + bytes([command]) + b"\x00" + _socks_addr(host, port))
    await writer.drain()
    reply = await reader.readexactly(3)
    if reply[1] != 0:
        raise UpstreamError(f"the upstream refused {host}:{port} (SOCKS5 code {reply[1]})")
    return await _read_socks_addr(reader)


class SocksUdp:
    """One SOCKS5 UDP association with an upstream; replies go to `on_reply(data, (host, port))`."""

    def __init__(self, on_reply):
        self.on_reply = on_reply
        self.transport = None
        self.control = None
        self.closed = False

    async def open(self, server, port, username="", password=""):
        reader, writer = await asyncio.wait_for(asyncio.open_connection(server, port), CONNECT_TIMEOUT)
        self.control = writer
        relay_host, relay_port = await asyncio.wait_for(
            socks5_handshake(reader, writer, username, password, command=3), CONNECT_TIMEOUT)
        if relay_host in ("0.0.0.0", "::"):
            relay_host = server
        outer = self

        class Proto(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                parsed = _parse_socks_udp(data)
                if parsed:
                    outer.on_reply(parsed[2], (parsed[0], parsed[1]))

        loop = asyncio.get_running_loop()
        self.transport, _ = await loop.create_datagram_endpoint(Proto, remote_addr=(relay_host, relay_port))
        self._watch = asyncio.ensure_future(self._watch_control(reader))
        return self

    async def _watch_control(self, reader):
        try:
            while await reader.read(1024):
                pass
        except (OSError, asyncio.CancelledError):
            pass
        self.close()

    def send(self, host, port, data):
        if not self.closed and self.transport is not None:
            self.transport.sendto(b"\x00\x00\x00" + _socks_addr(host, port) + data)

    def close(self):
        if self.closed:
            return
        self.closed = True
        if self.transport is not None:
            self.transport.close()
        if self.control is not None:
            try:
                self.control.close()
            except OSError:
                pass


# ---------------------------------------------------------------- child processes
class ManagedProcess:
    """A helper program (sing-box, tor) restarted when it stops; output goes to the bridge log."""

    def __init__(self, label, argv, cwd, ready_marker=None):
        self.label = label
        self.argv = argv
        self.cwd = cwd
        self.ready_marker = ready_marker
        self.ready = ready_marker is None
        self.process = None
        self.task = None
        self.stopped = False
        self.last_line = ""

    def start(self):
        self.task = asyncio.ensure_future(self._run())

    async def _run(self):
        delay = 2
        while not self.stopped:
            kwargs = {}
            if sys.platform == "win32":
                kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            started = time.monotonic()
            try:
                self.process = await asyncio.create_subprocess_exec(
                    *self.argv, cwd=self.cwd, stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, **kwargs)
            except OSError as error:
                log.error("[%s] cannot start %s: %s", self.label, self.argv[0], error)
                self.last_line = str(error)
                await asyncio.sleep(30)
                continue
            log.info("[%s] started (pid %s)", self.label, self.process.pid)
            while True:
                line = await self.process.stdout.readline()
                if not line:
                    break
                text = line.decode("utf-8", errors="replace").rstrip()
                text = "".join(ch for ch in text if ch >= " " or ch == "\t")
                for code in ("[31m", "[36m", "[33m", "[37m", "[0m", "[38;5;"):
                    text = text.replace(code, "")
                self.last_line = text[-300:]
                if self.ready_marker and self.ready_marker in text:
                    self.ready = True
                if "ERROR" in text or "FATAL" in text or "[warn]" in text or "Bootstrapped" in text \
                        or "FATAL" in text or "[err]" in text:
                    log.info("[%s] %s", self.label, text[-300:])
            code = await self.process.wait()
            self.ready = self.ready_marker is None
            if self.stopped:
                break
            log.warning("[%s] stopped (exit code %s); restarting", self.label, code)
            delay = 2 if time.monotonic() - started > 60 else min(delay * 2, 60)
            await asyncio.sleep(delay)

    async def stop(self):
        self.stopped = True
        if self.process is not None and self.process.returncode is None:
            try:
                self.process.terminate()
                await asyncio.wait_for(self.process.wait(), 5)
            except (ProcessLookupError, asyncio.TimeoutError):
                try:
                    self.process.kill()
                except ProcessLookupError:
                    pass
        if self.task is not None:
            self.task.cancel()


# ---------------------------------------------------------------- upstreams
class Upstream:
    def __init__(self, name, kind):
        self.name = name
        self.kind = kind
        self.server = "127.0.0.1"
        self.port = 0
        self.username = ""
        self.password = ""
        self.protocol = "socks5"      # how the bridge talks to it: socks5 or http
        self.udp = False
        self.error = ""
        self.description = kind
        self.process = None           # ManagedProcess for tor
        self.timeout = CONNECT_TIMEOUT

    def state(self):
        if self.error:
            return "error"
        if self.process is not None and not self.process.ready:
            return "starting"
        return "ready"

    async def open_tcp(self, host, port):
        if self.error:
            raise UpstreamError(f"upstream '{self.name}' is not available: {self.error}")
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(self.server, self.port), CONNECT_TIMEOUT)
        except (OSError, asyncio.TimeoutError) as error:
            raise UpstreamError(f"upstream '{self.name}' ({self.server}:{self.port}) is not reachable: {error or 'timeout'}")
        try:
            if self.protocol == "http":
                await asyncio.wait_for(self._http_connect(reader, writer, host, port), self.timeout)
            else:
                await asyncio.wait_for(
                    socks5_handshake(reader, writer, self.username, self.password, 1, host, port), self.timeout)
        except asyncio.TimeoutError:
            writer.close()
            raise UpstreamError(f"upstream '{self.name}': no answer for {host}:{port}")
        except (OSError, asyncio.IncompleteReadError, UpstreamError) as error:
            writer.close()
            raise UpstreamError(f"upstream '{self.name}': {error}")
        return reader, writer

    async def _http_connect(self, reader, writer, host, port):
        target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        request = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
        if self.username:
            token = base64.b64encode(f"{self.username}:{self.password}".encode()).decode()
            request += f"Proxy-Authorization: Basic {token}\r\n"
        writer.write((request + "\r\n").encode())
        await writer.drain()
        head = await reader.readuntil(b"\r\n\r\n")
        status = head.split(b"\r\n", 1)[0].split(b" ")
        if len(status) < 2 or status[1] != b"200":
            first = head.split(b"\r\n", 1)[0].decode(errors="replace")
            raise UpstreamError(f"HTTP proxy refused {target}: {first}")

    async def open_udp(self, on_reply):
        if not self.udp or self.error:
            return None
        return await SocksUdp(on_reply).open(self.server, self.port, self.username, self.password)


class CompiledRule:
    def __init__(self, entry):
        self.upstream = str(entry.get("upstream") or DIRECT)
        self.users = set(entry.get("users") or [])
        suffixes = set()
        cidrs = []
        for group in entry.get("services") or []:
            spec = SERVICE_GROUPS.get(group)
            if spec:
                suffixes.update(spec.get("domains", []))
                cidrs.extend(spec.get("ip_cidr", []))
        for domain in entry.get("domains") or []:
            domain = str(domain).strip().lower().lstrip("*.").rstrip(".")
            if domain:
                suffixes.add(domain)
        cidrs.extend(entry.get("ip_cidr") or [])
        self.suffixes = suffixes
        self.networks = []
        for cidr in cidrs:
            try:
                self.networks.append(ipaddress.ip_network(str(cidr).strip(), strict=False))
            except ValueError:
                pass

    def applies_to(self, user):
        return not self.users or (user is not None and user.name in self.users)

    def match(self, host, sniffed=None):
        names = [n.lower().rstrip(".") for n in (sniffed, host) if n and not _is_ip(n)]
        for name in names:
            for suffix in self.suffixes:
                if name == suffix or name.endswith("." + suffix):
                    return True
        if _is_ip(host) and self.networks:
            ip = ipaddress.ip_address(host)
            if ip.version == 6 and ip.ipv4_mapped:
                ip = ip.ipv4_mapped
            return any(ip in net for net in self.networks if net.version == ip.version)
        return False


class UpstreamRouter:
    def __init__(self, app_dir, data_dir):
        self.app_dir = app_dir
        self.data_dir = data_dir
        self.upstreams = {}
        self.rules = []
        self.default = DIRECT
        self.singbox = None
        self.singbox_config = None
        self.singbox_ports = {}
        self.tor_processes = {}
        self.config = {}
        self._lock = None

    # ------------------------------------------------ configuration
    async def configure(self, cfg):
        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            await self._configure(cfg)

    async def _configure(self, cfg):
        self.config = cfg
        self.rules = [CompiledRule(r) for r in cfg.get("route_rules") or [] if isinstance(r, dict)]
        self.default = str(cfg.get("default_upstream") or DIRECT)
        upstreams = {}
        singbox_entries = []
        wanted_tor = {}
        for entry in cfg.get("upstreams") or []:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name") or "").strip()
            kind = str(entry.get("type") or "").strip().lower()
            if not name or name in (DIRECT, BLOCK) or kind not in UPSTREAM_TYPES:
                log.error("Upstream %r: needs a name (not direct/block) and a type (%s)", name, ", ".join(UPSTREAM_TYPES))
                continue
            up = Upstream(name, kind)
            if kind in ("socks5", "http"):
                up.server = str(entry.get("server") or "").strip()
                up.port = int(entry.get("port") or (1080 if kind == "socks5" else 8080))
                up.username = str(entry.get("username") or "")
                up.password = str(entry.get("password") or "")
                up.protocol = kind
                up.udp = kind == "socks5" and bool(entry.get("udp", True))
                up.description = f"{kind} {up.server}:{up.port}"
                if not up.server:
                    up.error = "no server address"
            elif kind == "tor":
                up.timeout = TOR_CONNECT_TIMEOUT
                wanted_tor[name] = entry
            else:  # link / singbox
                try:
                    if kind == "link":
                        outbound = link_to_outbound(entry.get("link", ""), tag=f"out-{name}")
                    else:
                        outbound = dict(entry.get("outbound") or {})
                        if not outbound.get("type"):
                            raise LinkError("\"outbound\" needs a sing-box outbound with a type")
                        outbound["tag"] = f"out-{name}"
                    up.description = describe(outbound)
                    up.udp = outbound.get("type") not in ("http",)
                    singbox_entries.append((up, outbound))
                except (LinkError, ValueError, TypeError) as error:
                    up.error = str(error)
            upstreams[name] = up
        await self._sync_tor(wanted_tor, upstreams)
        await self._sync_singbox(singbox_entries)
        self.upstreams = upstreams
        for name in {r.upstream for r in self.rules} | {self.default}:
            if name not in (DIRECT, BLOCK) and name not in upstreams:
                log.error("Routing uses upstream '%s', which is not defined", name)
        if upstreams:
            log.info("Upstreams: %s", "; ".join(f"{u.name} = {u.description}" + (f" (ERROR: {u.error})" if u.error else "")
                                                for u in upstreams.values()))

    async def _sync_tor(self, wanted, upstreams):
        for name in list(self.tor_processes):
            if name not in wanted:
                await self.tor_processes.pop(name)[1].stop()
        for name, entry in wanted.items():
            up = upstreams[name]
            if entry.get("start", True) is False:
                up.server = str(entry.get("server") or "127.0.0.1")
                up.port = int(entry.get("port") or 9050)
                up.description = f"Tor (running at {up.server}:{up.port})"
                continue
            port = int(entry.get("port") or TOR_DEFAULT_PORT)
            bridges = [b.strip() for b in entry.get("bridges") or [] if str(b).strip()]
            key = json.dumps([port, bridges, entry.get("tor_path", ""), entry.get("exit_countries", "")])
            current = self.tor_processes.get(name)
            if current and current[0] == key:
                up.port, up.process = port, current[1]
                up.description = f"Tor (own instance, port {port})"
                continue
            if current:
                await self.tor_processes.pop(name)[1].stop()
            tor = binaries.find_tor(self.app_dir, entry.get("tor_path", ""))
            if not tor:
                if _port_open(9050):
                    up.port = 9050
                    up.description = "Tor (system service on port 9050)"
                    continue
                up.error = ("tor is not installed (Linux: sudo apt install tor; Windows: run "
                            "setup_windows.ps1 -Role server -Only tor, or put tor.exe in bin\\)")
                continue
            tor_dir = os.path.join(self.data_dir, f"tor-{name}")
            os.makedirs(tor_dir, exist_ok=True)
            lines = [f"SocksPort 127.0.0.1:{port}", f"DataDirectory {tor_dir}", "Log notice stdout",
                     "AvoidDiskWrites 1"]
            countries = str(entry.get("exit_countries", "")).strip()
            if countries:
                codes = ",".join("{" + c.strip().lower() + "}" for c in countries.split(",") if c.strip())
                lines += [f"ExitNodes {codes}", "StrictNodes 1"]
            if bridges:
                lines.append("UseBridges 1")
                plugin = binaries.find_lyrebird(tor)
                if plugin:
                    lines.append(f"ClientTransportPlugin meek_lite,obfs2,obfs3,obfs4,scramblesuit,snowflake,webtunnel exec {plugin}")
                lines += [b if b.lower().startswith("bridge ") else f"Bridge {b}" for b in bridges]
            torrc = os.path.join(tor_dir, "torrc")
            with open(torrc, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            process = ManagedProcess(f"tor {name}", [tor, "-f", torrc], tor_dir, ready_marker="Bootstrapped 100%")
            process.start()
            self.tor_processes[name] = (key, process)
            up.port, up.process = port, process
            up.description = f"Tor (own instance, port {port})"

    async def _sync_singbox(self, entries):
        if not entries:
            if self.singbox:
                await self.singbox.stop()
                self.singbox = None
                self.singbox_config = None
            return
        inbounds, outbounds, endpoints, rules = [], [], [], []
        dns_servers = [{"type": "local", "tag": "local"}]
        for up, outbound in entries:
            port = self.singbox_ports.get(up.name) or _free_port()
            self.singbox_ports[up.name] = port
            up.port = port
            tag = outbound["tag"]
            inbound = f"in-{up.name}"
            inbounds.append({"type": "socks", "tag": inbound, "listen": "127.0.0.1", "listen_port": port})
            dns_list = outbound.pop("_dns", None)
            if is_endpoint(outbound):
                endpoints.append(outbound)
                # A WireGuard tunnel carries IP packets: resolve names through the tunnel first.
                dns_tag = f"dns-{up.name}"
                dns_ip = next((d for d in dns_list or [] if _is_ip(d)), "1.1.1.1")
                dns_servers.append({"type": "tcp", "tag": dns_tag, "server": dns_ip, "detour": tag})
                rules.append({"inbound": [inbound], "action": "resolve", "server": dns_tag, "strategy": "prefer_ipv4"})
            else:
                outbounds.append(outbound)
            rules.append({"inbound": [inbound], "outbound": tag})
        outbounds.append({"type": "direct", "tag": "direct"})
        config = {"log": {"level": "warn", "timestamp": False},
                  "dns": {"servers": dns_servers, "final": "local"},
                  "inbounds": inbounds, "outbounds": outbounds,
                  "route": {"rules": rules, "final": "direct", "default_domain_resolver": "local"}}
        if endpoints:
            config["endpoints"] = endpoints
        if config == self.singbox_config and self.singbox is not None:
            return
        exe = binaries.ensure_singbox(self.app_dir, self.config.get("singbox_path", ""))
        if not exe:
            for up, _ in entries:
                up.error = "sing-box is not available (see the log)"
            return
        path = os.path.join(self.data_dir, "upstreams-singbox.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(config, f, indent=1)
        if self.singbox:
            await self.singbox.stop()
        self.singbox = ManagedProcess("upstream sing-box", [exe, "run", "-c", path], self.data_dir)
        self.singbox.start()
        self.singbox_config = config
        for _ in range(30):
            if all(_port_open(up.port) for up, _ in entries):
                break
            await asyncio.sleep(0.2)

    async def close(self):
        if self.singbox:
            await self.singbox.stop()
        for _, process in self.tor_processes.values():
            await process.stop()
        self.tor_processes.clear()

    # ------------------------------------------------ decisions
    def wants_sniff(self, host, user):
        """Look at the first bytes when the client gave only an IP and a domain rule could apply."""
        if not _is_ip(host):
            return False
        return any(rule.suffixes and rule.applies_to(user) for rule in self.rules)

    def choose(self, host, user=None, sniffed=None):
        return self.decide(host, user, sniffed)[0]

    def decide(self, host, user=None, sniffed=None):
        """(upstream name, True when a rule matched the sniffed server name rather than the address)."""
        for rule in self.rules:
            if rule.applies_to(user) and rule.match(host, sniffed):
                by_name = bool(sniffed) and _is_ip(host) and not rule.match(host)
                return rule.upstream, by_name
        personal = getattr(user, "upstream", "") if user is not None else ""
        return personal or self.default, False

    def get(self, name):
        return self.upstreams.get(name)

    def status(self):
        return {name: {"type": up.kind, "state": up.state(), "description": up.description, "error": up.error,
                       "last": up.process.last_line if up.process else ""}
                for name, up in self.upstreams.items()}

    @property
    def active(self):
        return bool(self.rules) or self.default != DIRECT or bool(self.upstreams)


# ---------------------------------------------------------------- text for the panel / admin
def upstream_summary(entry):
    kind = entry.get("type")
    if kind == "tor":
        extra = []
        if entry.get("bridges"):
            extra.append(f"{len(entry['bridges'])} bridge(s)")
        if entry.get("exit_countries"):
            extra.append("exit " + entry["exit_countries"])
        if entry.get("start") is False:
            extra.append(f"existing Tor at {entry.get('server', '127.0.0.1')}:{entry.get('port', 9050)}")
        return "Tor" + (f" ({', '.join(extra)})" if extra else "")
    if kind == "link":
        try:
            return describe(link_to_outbound(entry.get("link", ""), "x"))
        except (LinkError, ValueError):
            return "invalid link"
    if kind in ("socks5", "http"):
        return f"{kind} {entry.get('server', '')}:{entry.get('port', '')}" + (" (login)" if entry.get("username") else "")
    return kind or "?"


def rule_summary(rule):
    parts = [SERVICE_GROUPS.get(s, {}).get("title", s) for s in rule.get("services") or []]
    domains = rule.get("domains") or []
    parts += domains[:4] + ([f"+{len(domains) - 4} more"] if len(domains) > 4 else [])
    parts += rule.get("ip_cidr") or []
    return ", ".join(parts)
