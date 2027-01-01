"""TapikVPN bridge server (remote side, Linux or Windows, Python 3.10+, stdlib only).

    python -m tapik_bridge.admin init                       # creates bridge_server.json
    python -m tapik_bridge.admin add ali --port 8443 --speed 20 --quota 50 --days 30
    python -m tapik_bridge.server --config bridge_server.json

Users, ports, speed, quota and expiry are read from the config file and
reloaded automatically when it changes; no restart needed (TLS settings and
the listen address need a restart).

Probe resistance: a connection that is not a valid, authenticated WebSocket
upgrade gets the same answer as an ordinary nginx site (404), or is forwarded
to the "fallback" web server, so the port looks like a normal HTTPS site.
"""

import argparse
import asyncio
import base64
import datetime
import email.utils
import functools
import ipaddress
import json
import logging
import logging.handlers
import math
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import time

from . import __version__, gre, selfupdate
from .dohresolve import DohResolver
from .smartdns import SmartDNS, _public as public_dns_address
from .trusted_edge import AUTH_HEADER as EDGE_AUTH_HEADER, TrustedEdgePolicy, TrustedEdgeConfigError, TrustedEdgeDenied
from . import route_access
from .service_routing import ServiceRouting, SMARTDNS
from .egress_registry import BoundEgressRegistry
from .egress_policy import EgressDenied, _name as egress_name
from .tor_resolve import canonical_tor_hostname, public_tor_address
from .auto_cert import AutoCertificate
from .protocol import (
    AUTH_COOKIE, CMD_CONNECT, CMD_MUX, CMD_PING, CMD_UDP, CMD_UPDATE, TIME_WINDOW, MAX_DATAGRAM,
    ST_BAD_REQUEST, ST_CONNECT_FAILED, ST_DEVICE_BLOCKED, ST_DISABLED, ST_EXPIRED, ST_FORBIDDEN, ST_OK, ST_QUOTA,
    ST_TOO_MANY, ST_TOO_MANY_DEVICES,
    STATUS_TEXT, BridgeError, LimitReached, RateLimiter, TCPStream, WSStream,
    check_mac, close_writer, decode_address, encode_address, fingerprint, parse_cookies, parse_http_head, parse_token,
    read_http_head, relay, ws_accept,
)
from .mux import MUX_REPLY, SERVER_IDLE_TIMEOUT, MuxSession
from .inbounds import Inbounds
from .engine import Engine
from .vpnserver import VpnServers
from .wireguard import INTERNAL_PORT, WireGuardInbound
from .upstream import BLOCK, DIRECT, PeekStream, UpstreamError, UpstreamRouter, sniff_host

log = logging.getLogger("tapik_bridge.server")

DEFAULT_CONFIG = "bridge_server.json"
HEAD_TIMEOUT = 20
CONNECT_TIMEOUT = 15
USAGE_SAVE_INTERVAL = 15
RELOAD_INTERVAL = 3
UDP_IDLE_TIMEOUT = 180
HISTORY_DAYS = 120
LIVE_FILE = "live.json"
HISTORY_FILE = "history.jsonl"
HISTORY_MAX_BYTES = 5 * 1024 * 1024
CONTROL_DIR = "control"
PROXY_SESSION_LINGER = 60
GB = 1024 ** 3


def this_month():
    return datetime.date.today().strftime("%Y-%m")


class Session:
    """One connected device (one multiplexed connection) of a user."""

    def __init__(self, user, mux, ip, port, hello):
        self.id = os.urandom(4).hex()
        self.user = user
        self.mux = mux
        self.ip = ip
        self.port = port
        self.platform = str(hello.get("client", "?"))[:20]
        self.version = str(hello.get("version", ""))[:20]
        self.name = str(hello.get("name", ""))[:60]
        device = str(hello.get("device", ""))[:64]
        # older clients send no device id: one device per IP address and platform
        self.device = device or f"{ip}/{self.platform}"
        self.started = time.time()
        self.up = 0
        self.down = 0
        self._mark = (time.monotonic(), 0, 0)
        self.closers = set()   # connections of a standard-protocol session (VLESS, Trojan, SOCKS, HTTP)
        self.refs = 0
        self.smart_dns_mode = "inherit"  # authenticated negotiation sets explicit choice
        self.smart_dns_generation = None
        self.egress_route = None
        self.egress_registry = None
        self.service_policy = None
        self.egress_transport = None
        self.service_selection = None
        self.service_udp = False

    def close(self):
        if self.mux is not None:
            self.mux.close()
        for item in list(self.closers):
            item.close()

    def record(self):
        now = time.monotonic()
        then, up, down = self._mark
        elapsed = max(now - then, 0.001)
        self._mark = (now, self.up, self.down)
        return {"id": self.id, "user": self.user.name, "device": self.device, "name": self.name,
                "platform": self.platform, "version": self.version, "ip": self.ip, "port": self.port,
                "started": self.started, "up": self.up, "down": self.down,
                "streams": len(self.mux.streams) if self.mux else len(self.closers),
                "up_bps": int((self.up - up) / elapsed), "down_bps": int((self.down - down) / elapsed)}


def detect_ipv6():
    """True when this server has a global IPv6 route (no packet is sent)."""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.connect(("2001:4860:4860::8888", 53))
            return is_public_ip(s.getsockname()[0])
    except (OSError, ValueError):
        return False

NOT_FOUND_BODY = (
    b"<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n"
    b"<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
)
BAD_REQUEST_BODY = (
    b"<html>\r\n<head><title>400 Bad Request</title></head>\r\n<body>\r\n"
    b"<center><h1>400 Bad Request</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
)


def is_public_ip(ip: str) -> bool:
    addr = ipaddress.ip_address(ip.split("%", 1)[0])
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global and not addr.is_multicast


def human(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def parse_expiry(value):
    if not value:
        return None
    try:
        day = datetime.date.fromisoformat(str(value)[:10])
    except ValueError:
        log.error("Invalid expires date %r (use YYYY-MM-DD); account treated as expired", value)
        return 0.0
    return datetime.datetime.combine(day, datetime.time.max).timestamp()


class User:
    def __init__(self, name):
        self.name = name
        self.password = ""
        self.ports = set()
        self.enabled = True
        self.expires_at = None
        self.quota = 0
        self.max_connections = 0
        self.max_devices = 0
        self.blocked_devices = set()
        self.quota_period = ""        # "" (whole account) or "month" (resets on the 1st)
        self.period = ""
        self.speed_up = RateLimiter()
        self.speed_down = RateLimiter()
        self._up_rate = self._down_rate = None
        self.used = 0
        self.up = 0
        self.down = 0
        self.days = {}            # "YYYY-MM-DD" -> [up, down]
        self.last_seen = 0
        self.last_ip = ""
        self.reset_token = ""
        self.streams = set()
        self.require_named_egress = False
        self.smart_dns_client_choice = False
        self.upstream = ""        # this user's default way out ("" = the bridge's default_upstream)
        self.sessions = set()
        self._rate_mark = (time.monotonic(), 0, 0)
        self.top = {}             # destination host -> bytes today (what uses the traffic)
        self.top_day = ""

    def add_destination(self, host, n):
        today = datetime.date.today().isoformat()
        if self.top_day != today:
            self.top, self.top_day = {}, today
        if host not in self.top and len(self.top) >= 2000:
            host = "(other)"
        self.top[host] = self.top.get(host, 0) + n

    def add_traffic(self, n, upload):
        self.used += n
        day = self.days.setdefault(datetime.date.today().isoformat(), [0, 0])
        if upload:
            self.up += n
            day[0] += n
        else:
            self.down += n
            day[1] += n

    def load_usage(self, saved):
        self.used = int(saved.get("bytes", 0))
        self.up = int(saved.get("up", 0))
        self.down = int(saved.get("down", 0))
        self.days = {k: list(v) for k, v in (saved.get("days") or {}).items()}
        self.last_seen = float(saved.get("last_seen", 0) or 0)
        self.last_ip = str(saved.get("last_ip", ""))
        self.reset_token = str(saved.get("reset", ""))
        self.period = str(saved.get("period", ""))
        self._rate_mark = (time.monotonic(), self.up, self.down)

    def usage_record(self):
        if len(self.days) > HISTORY_DAYS:
            for key in sorted(self.days)[:-HISTORY_DAYS]:
                del self.days[key]
        return {"bytes": self.used, "up": self.up, "down": self.down, "reset": self.reset_token,
                "period": self.period, "days": self.days, "last_seen": self.last_seen, "last_ip": self.last_ip}

    def live_record(self):
        now = time.monotonic()
        then, up, down = self._rate_mark
        elapsed = max(now - then, 0.001)
        today = datetime.date.today().isoformat()
        record = {"connections": len(self.streams), "sessions": len(self.sessions),
                  "devices": len({s.device for s in self.sessions}),
                  "month": self.month_bytes(),
                  "up_bps": int((self.up - up) / elapsed), "down_bps": int((self.down - down) / elapsed),
                  "bytes": self.used, "up": self.up, "down": self.down,
                  "today": today, "today_bytes": self.days.get(today, [0, 0]),
                  "top": sorted(self.top.items(), key=lambda kv: -kv[1])[:15] if self.top_day == today else [],
                  "last_seen": self.last_seen, "last_ip": self.last_ip}
        self._rate_mark = (now, self.up, self.down)
        return record

    def month_bytes(self):
        prefix = this_month()
        return sum(sum(v) for k, v in self.days.items() if k.startswith(prefix))

    def check_period(self):
        """Monthly quota: start counting again on the 1st of every month. True when reset."""
        if self.quota_period != "month":
            return False
        month = this_month()
        if self.period == month:
            return False
        first = not self.period
        self.period = month
        if first:
            self.used = self.month_bytes()
            self.up = sum(v[0] for k, v in self.days.items() if k.startswith(month))
            self.down = sum(v[1] for k, v in self.days.items() if k.startswith(month))
        else:
            self.used = self.up = self.down = 0
        self._rate_mark = (time.monotonic(), self.up, self.down)
        return True

    def update(self, entry):
        self.password = str(entry.get("password", ""))
        ports = entry.get("ports", entry.get("port"))
        if isinstance(ports, int):
            ports = [ports]
        self.ports = {int(p) for p in (ports or [])}
        self.enabled = bool(entry.get("enabled", True))
        self.expires_at = parse_expiry(entry.get("expires"))
        self.quota = int(float(entry.get("quota_gb", 0) or 0) * GB)
        self.max_connections = int(entry.get("max_connections", 0) or 0)
        self.max_devices = int(entry.get("max_devices", 0) or 0)
        self.blocked_devices = {str(d) for d in (entry.get("blocked_devices") or [])}
        self.quota_period = "month" if entry.get("quota_period") == "month" else ""
        self.upstream = str(entry.get("upstream") or "").strip()
        self.require_named_egress = entry.get('require_named_egress') is True
        self.smart_dns_client_choice = entry.get("smart_dns_client_choice") is True
        speed = float(entry.get("speed_mbps", 0) or 0)
        up = float(entry.get("upload_mbps", speed) or 0)
        down = float(entry.get("download_mbps", speed) or 0)
        if up != self._up_rate:
            self.speed_up.set_rate(up * 1_000_000 / 8)
            self._up_rate = up
        if down != self._down_rate:
            self.speed_down.set_rate(down * 1_000_000 / 8)
            self._down_rate = down

    def block_status(self):
        if not self.enabled:
            return ST_DISABLED
        if self.expires_at is not None and time.time() > self.expires_at:
            return ST_EXPIRED
        if self.quota and self.used >= self.quota:
            return ST_QUOTA
        return None

    def info(self):
        return {
            "user": self.name,
            "used_bytes": self.used,
            "quota_bytes": self.quota or None,
            "remaining_bytes": max(0, self.quota - self.used) if self.quota else None,
            "days_remaining": max(0, math.ceil((self.expires_at - time.time()) / 86400))
                              if self.expires_at is not None else None,
            "quota_period": self.quota_period or None,
            "max_devices": self.max_devices or None,
            "expires": (datetime.datetime.fromtimestamp(self.expires_at).date().isoformat()
                        if self.expires_at else None),
            "upload_mbps": self._up_rate or None,
            "download_mbps": self._down_rate or None,
        }

    def close_all(self):
        for stream in list(self.streams):
            stream.close()
        for session in list(self.sessions):
            session.close()


class BridgeServer:
    # Optional feature is off even for legacy partially initialized instances.
    smart_dns = None
    smart_dns_generation = 0
    egress_registry = None

    def __init__(self, config_path):
        self.config_path = config_path
        self.config_mtime = None
        self.config = {}
        self.doh = None                 # DohResolver when "dns_mode": "doh"
        self.smart_dns = None
        self.smart_dns_generation = 0
        self.egress_registry = None
        self.service_policy = None
        self.trusted_edge = None
        self.edge_admission_failed = False
        self.edge_admission_generation = 0
        self.edge_connections = {}  # active and pending HTTP/raw ingress tasks
        self.users = {}
        self.listeners = {}
        self.listener_kind = {}
        self.ssl_context = None
        self.auto_certificate = None
        self.seen_nonces = {}
        self.usage_path = None
        self.usage_dirty = False
        self.listen_host = "0.0.0.0"
        self.has_ipv6 = False
        self.live_path = None
        self.history_path = None
        self.control_dir = None
        self.restart_requested = False
        self._stop = None
        self.update_status = {"state": "idle"}
        self._update_now = None
        self._total_mark = (time.monotonic(), 0, 0)
        self.total_up = 0
        self.total_down = 0
        self.inbounds = Inbounds(self)
        self.gre = gre.GreRelay()
        app_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.router = UpstreamRouter(app_dir, os.path.join(app_dir, "bridge_data"))
        self.wireguard = WireGuardInbound(self)
        self.vpnservers = VpnServers(self)
        self.engine = Engine(self)
        self.data_dir = None

    # ---------------------------------------------------------- config / usage
    def _read_config(self):
        with open(self.config_path, "r", encoding="utf-8") as f:
            return json.load(f)

    def _load_usage(self):
        if self.usage_path and os.path.exists(self.usage_path):
            try:
                with open(self.usage_path, "r", encoding="utf-8") as f:
                    return json.load(f)
            except (OSError, ValueError) as error:
                log.error("Cannot read usage file: %s", error)
        return {}

    def save_usage(self, force=False):
        if not self.usage_path or not (self.usage_dirty or force):
            return
        data = {u.name: u.usage_record() for u in self.users.values()}
        tmp = self.usage_path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            os.replace(tmp, self.usage_path)
            self.usage_dirty = False
        except OSError as error:
            log.error("Cannot save usage: %s", error)

    def _invalidate_edge_admission(self):
        self.edge_admission_generation += 1
        try:
            current = asyncio.current_task()
        except RuntimeError:
            current = None
        for task, writer in tuple(self.edge_connections.items()):
            close_writer(writer)
            if task is not None and task is not current:
                task.cancel()
        for user in self.users.values():
            user.close_all()

    def apply_config(self, cfg, initial=False):
        try:
            edge = TrustedEdgePolicy.from_config(cfg)
        except TrustedEdgeConfigError:
            # A malformed attempted enable/rotation may not silently leave a
            # previously direct listener open. Valid explicit rollback restores it.
            if not self.edge_admission_failed:
                self.edge_admission_failed = True
                self._invalidate_edge_admission()
            raise
        if getattr(self, "edge_admission_failed", False) or edge != getattr(self, "trusted_edge", None):
            self.edge_admission_failed = True
            self._invalidate_edge_admission()
        smart_dns = SmartDNS.from_config(cfg)  # validate before mutating users or policy
        route_access.validate_strict(cfg)
        if (any(u.get("require_named_egress") for u in cfg.get("users", [])) and
                (route_access.classic_enabled(self.config or {}) or self.vpnservers.may_have_active_classic_tunnel())):
            raise ValueError("Stop classic VPN servers before enabling named-only access")
        egress_registry = BoundEgressRegistry.from_bridge_config(cfg)
        service_policy = ServiceRouting.from_config(cfg, egress_registry)
        old_dns_key = self.smart_dns.policy_key if self.smart_dns is not None else None
        new_dns_key = smart_dns.policy_key if smart_dns is not None else None
        dns_changed = old_dns_key != new_dns_key
        usage = self._load_usage() if initial else {}
        seen = set()
        for entry in cfg.get("users", []):
            name = str(entry.get("name", "")).strip()
            if not name or not entry.get("password") or len(name.encode("utf-8")) > 255:
                log.error("Skipping invalid user entry: %r", name)
                continue
            seen.add(name)
            user = self.users.get(name)
            if user is None:
                user = self.users[name] = User(name)
                user.load_usage(usage.get(name, {}))
            old_password = user.password
            old_required = user.require_named_egress
            old_dns_choice = user.smart_dns_client_choice
            user.update(entry)
            if user.check_period():
                self.usage_dirty = True
            if ((old_password and old_password != user.password) or old_dns_choice != user.smart_dns_client_choice
                    or old_required != user.require_named_egress):
                user.close_all()  # logged-in sessions must log in again after permission change
            reset = str(entry.get("reset_usage", ""))
            if reset and reset != user.reset_token:
                user.used = user.up = user.down = 0
                user._rate_mark = (time.monotonic(), 0, 0)
                user.reset_token = reset
                self.usage_dirty = True
                log.info("Usage of %s reset", name)
            if user.block_status() is not None and (user.streams or user.sessions):
                user.close_all()
            for session in list(user.sessions):
                if session.device in user.blocked_devices:
                    log.info("Device %s of %s is blocked: disconnected", session.name or session.device, name)
                    session.close()
        for name in list(self.users):
            if name not in seen:
                self.users.pop(name).close_all()
                log.info("User %s removed", name)
        # Revoke negotiated sessions before the new config/router can be used.
        # A pending handshake also retains its old snapshot and cannot open a stream.
        for user in self.users.values():
            for session in list(user.sessions):
                if (getattr(session, "egress_route", None) is not None or
                        getattr(session, "service_selection", None) is not None):
                    session.close()
        if dns_changed:
            # DNS sessions/streams must reconnect under a changed policy. This
            # also discards UDP resolver caches and stale in-flight acknowledgements.
            for user in self.users.values():
                user.close_all()
            self.smart_dns_generation += 1
        self.config = cfg
        self.smart_dns = smart_dns
        self.egress_registry = egress_registry
        self.service_policy = service_policy
        doh_key = (cfg.get("dns_mode"), tuple(cfg.get("doh_servers") or ()), cfg.get("dns_tcp53"))
        if doh_key != getattr(self, "_doh_key", None):
            self._doh_key = doh_key
            self.doh = DohResolver.from_config(cfg)
            if self.doh:
                log.info("Destination names are resolved by DoH: %s", ", ".join(self.doh.servers))
        self.inbounds.rebuild(self.users, cfg.get("users", []))
        self.trusted_edge = edge
        self.edge_admission_failed = False
        if not initial:
            log.info("Config reloaded: %d user(s)", len(self.users))

    def wanted_ports(self):
        ports = set()
        default = self.config.get("port")
        if default:
            ports.add(int(default))
        for user in self.users.values():
            ports.update(user.ports)
        return ports - self.proxy_ports()

    def proxy_ports(self):
        """Plain (no TLS) ports for SOCKS5 and HTTP proxy clients."""
        ports = set()
        for p in self.config.get("proxy_ports") or []:
            try:
                ports.add(int(p))
            except (TypeError, ValueError):
                pass
        return ports

    def _bind_host(self):
        """0.0.0.0 / :: / empty = every IPv4 and IPv6 address of the server."""
        host = (self.listen_host or "").strip()
        return None if host in ("", "0.0.0.0", "::", "*") else host

    async def sync_listeners(self):
        wanted = {port: "main" for port in self.wanted_ports()}
        wanted.update({port: "proxy" for port in self.proxy_ports()})
        for port in list(self.listeners):
            if wanted.get(port) != self.listener_kind.get(port):
                self.listeners.pop(port).close()
                self.listener_kind.pop(port, None)
                log.info("Stopped listening on port %d", port)
        for port in sorted(set(wanted) - set(self.listeners)):
            kind = wanted[port]
            try:
                if kind == "proxy":
                    self.listeners[port] = await asyncio.start_server(
                        functools.partial(self._handle_proxy, port), self._bind_host(), port, reuse_address=True)
                    label = "SOCKS5 + HTTP proxy"
                else:
                    self.listeners[port] = await asyncio.start_server(
                        functools.partial(self._handle, port), self._bind_host(), port,
                        ssl=self.ssl_context, reuse_address=True,
                    )
                    label = ("TLS" if self.ssl_context else "plain HTTP/WebSocket") + ": Tapik, VLESS, Trojan, HTTPS proxy"
                self.listener_kind[port] = kind
                log.info("Listening on %s port %d (%s)", self._bind_host() or "all IPv4/IPv6 addresses", port, label)
            except OSError as error:
                log.error("Cannot listen on port %d: %s", port, error)

    async def _maintenance(self):
        last_save = time.monotonic()
        while True:
            await asyncio.sleep(RELOAD_INTERVAL)
            try:
                mtime = os.path.getmtime(self.config_path)
                if mtime != self.config_mtime:
                    self.config_mtime = mtime
                    self.apply_config(self._read_config())
                    await self.configure_helpers()
                    await self.sync_listeners()
                    if self.auto_certificate:
                        self.auto_certificate.wake.set()
            except (OSError, ValueError) as error:
                log.error("Config reload failed (keeping previous config): %s", error)
            for user in self.users.values():
                if user.check_period():
                    self.usage_dirty = True
                    log.info("New month: usage of %s starts again", user.name)
                if (user.streams or user.sessions) and user.block_status() is not None:
                    user.close_all()
            try:
                await self.vpnservers.refresh_users(self.data_dir)
            except OSError as error:
                log.error("VPN servers: cannot refresh logins: %s", error)
            self.run_control_commands()
            self.write_live()
            now = time.time()
            self.seen_nonces = {k: v for k, v in self.seen_nonces.items() if v > now}
            if time.monotonic() - last_save > USAGE_SAVE_INTERVAL:
                self.save_usage()
                last_save = time.monotonic()

    def run_control_commands(self):
        """Commands from the panel: one JSON file per command in bridge_data/control/."""
        if not self.control_dir or not os.path.isdir(self.control_dir):
            return
        for name in sorted(os.listdir(self.control_dir)):
            if not name.endswith(".json"):
                continue
            path = os.path.join(self.control_dir, name)
            try:
                with open(path, "r", encoding="utf-8") as f:
                    command = json.load(f)
            except (OSError, ValueError):
                command = {}
            try:
                os.remove(path)
            except OSError:
                pass
            action = command.get("action")
            user = self.users.get(str(command.get("user", "")))
            if action == "kick_user" and user is not None:
                n = len(user.sessions) + len(user.streams)
                user.close_all()
                log.info("Panel: disconnected %s (%d connection(s))", user.name, n)
            elif action == "kick_session":
                for u in self.users.values():
                    for session in list(u.sessions):
                        if session.id == command.get("session"):
                            session.close()
                            log.info("Panel: disconnected %s on %s (%s)", u.name, session.name or session.device,
                                     session.ip)
            elif action == "update_now":
                log.info("Panel: update the bridge from GitHub now")
                if self._update_now is not None:
                    self._update_now.set()
            elif action == "certificate_retry" and self.auto_certificate:
                self.auto_certificate.retry_now()
            elif action == "restart":
                log.info("Panel: restart the bridge")
                self.request_restart()
            elif action == "kick_all":
                for u in self.users.values():
                    u.close_all()
                log.info("Panel: disconnected every user")

    def request_restart(self):
        self.restart_requested = True
        if self._stop is not None and not self._stop.done():
            self._stop.set_result(None)

    async def _self_update_loop(self):
        """Checks GitHub for a newer bridge server, installs it and restarts (config "auto_update", default on)."""
        self._update_now = asyncio.Event()
        loop = asyncio.get_running_loop()
        started = time.monotonic()
        healthy = False
        first = True
        while True:
            hours = float(self.config.get("auto_update_hours", selfupdate.CHECK_HOURS) or selfupdate.CHECK_HOURS)
            wait = 150 if first else max(hours, 0.5) * 3600
            first = False
            deadline = time.monotonic() + wait
            forced = False
            while time.monotonic() < deadline:
                if not healthy and time.monotonic() - started > selfupdate.HEALTHY_AFTER:
                    healthy = True
                    selfupdate.mark_healthy(self.data_dir)
                try:
                    await asyncio.wait_for(self._update_now.wait(), timeout=min(30, max(deadline - time.monotonic(), 0.1)))
                    forced = True
                    break
                except asyncio.TimeoutError:
                    pass
            self._update_now.clear()
            if not forced and not self.config.get("auto_update", True):
                self.update_status = {"state": "off", "current": __version__}
                continue
            self.update_status = {"state": "checking", "current": __version__}
            try:
                manifest, entry = await loop.run_in_executor(None, selfupdate.check)
            except Exception as error:   # network, filtering, bad manifest
                self.update_status = {"state": "error", "current": __version__, "error": str(error)[:300],
                                      "checked": time.time()}
                log.warning("Update check failed: %s", error)
                continue
            latest = str(((manifest.get("files") or {}).get("server") or {}).get("version") or manifest.get("version"))
            if entry is None:
                self.update_status = {"state": "current", "current": __version__, "latest": latest,
                                      "checked": time.time()}
                continue
            version = selfupdate.entry_version(manifest, entry)
            if not forced and selfupdate.skipped(self.data_dir, version):
                self.update_status = {"state": "skipped", "current": __version__, "latest": version,
                                      "checked": time.time(),
                                      "error": "this version failed to start here before; update by hand"}
                continue
            log.info("Bridge server %s is on GitHub (this is %s): installing...", version, __version__)
            self.update_status = {"state": "installing", "current": __version__, "latest": version}
            try:
                await loop.run_in_executor(None, selfupdate.install, manifest, entry, self.data_dir)
            except Exception as error:
                self.update_status = {"state": "error", "current": __version__, "latest": version,
                                      "error": str(error)[:300], "checked": time.time()}
                log.error("Update to %s failed: %s", version, error)
                continue
            self.update_status = {"state": "restarting", "current": __version__, "latest": version}
            self.write_live()
            log.info("Restarting into bridge %s (clients reconnect by themselves)...", version)
            self.request_restart()
            return

    def write_history(self, session, reason=""):
        if not self.history_path:
            return
        record = {"user": session.user.name, "device": session.device, "name": session.name,
                  "platform": session.platform, "version": session.version, "ip": session.ip,
                  "port": session.port, "start": round(session.started), "end": round(time.time()),
                  "up": session.up, "down": session.down}
        if getattr(session, "egress_route", None) is not None:
            record["egress_route"] = session.egress_route
        if reason:
            record["refused"] = reason
        try:
            if os.path.exists(self.history_path) and os.path.getsize(self.history_path) > HISTORY_MAX_BYTES:
                os.replace(self.history_path, self.history_path + ".1")
            with open(self.history_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record) + "\n")
        except OSError as error:
            log.error("Cannot write connection history: %s", error)

    def write_live(self):
        """Live state for the panel: users, connected devices and current speed."""
        if not self.live_path:
            return
        now = time.monotonic()
        then, up, down = self._total_mark
        elapsed = max(now - then, 0.001)
        self._total_mark = (now, self.total_up, self.total_down)
        sessions = [s.record() for u in self.users.values() for s in u.sessions]
        data = {"time": time.time(), "server_version": __version__, "ipv6": self.has_ipv6,
                "up_bps": int((self.total_up - up) / elapsed), "down_bps": int((self.total_down - down) / elapsed),
                "users": {u.name: u.live_record() for u in self.users.values()},
                "upstreams": self.router.status(), "wireguard": self.wireguard.status(), "vpn_servers": self.vpnservers.status(), "engine": self.engine.status(),
                "self_update": self.update_status,
                "auto_certificate": self.auto_certificate.status() if self.auto_certificate else {},
                "sessions": sessions}
        try:
            tmp = self.live_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f)
            os.replace(tmp, self.live_path)
        except OSError:
            pass

    # ---------------------------------------------------------- connection handling
    def _authenticate(self, headers, port):
        token = parse_cookies(headers.get("cookie", "")).get(AUTH_COOKIE)
        parsed = parse_token(token) if token else None
        if not parsed:
            return None, "no token"
        username, timestamp, nonce, body, mac = parsed
        user = self.users.get(username)
        if user is None:
            return None, f"unknown user {username!r}"
        if user.ports and port not in user.ports:
            return None, f"user {username!r} not allowed on port {port}"
        if not check_mac(user.password, body, mac):
            return None, f"wrong password for {username!r}"
        if abs(time.time() - timestamp) > TIME_WINDOW:
            return None, f"clock difference too large for {username!r}"
        if nonce in self.seen_nonces:
            return None, f"replayed token for {username!r}"
        self.seen_nonces[nonce] = time.time() + 2 * TIME_WINDOW
        return user, None

    def proxy_session(self, user, client_ip, port, protocol):
        """Shared session (device = IP + protocol) for the standard protocols. (session, None) or (None, reason)."""
        if user.require_named_egress:
            return None, STATUS_TEXT[ST_FORBIDDEN]
        device = f"{client_ip}/{protocol}"
        status = user.block_status()
        if status is not None:
            return None, STATUS_TEXT.get(status, str(status))
        if device in user.blocked_devices:
            return None, STATUS_TEXT.get(ST_DEVICE_BLOCKED)
        for session in user.sessions:
            if session.device == device and session.mux is None:
                session.refs += 1
                user.last_seen = time.time()
                return session, None
        devices = {s.device for s in user.sessions}
        if user.max_devices and len(devices) >= user.max_devices:
            return None, STATUS_TEXT.get(ST_TOO_MANY_DEVICES)
        session = Session(user, None, client_ip, port, {"client": protocol, "device": device})
        session.refs = 1
        user.sessions.add(session)
        user.last_seen = time.time()
        user.last_ip = client_ip
        self.usage_dirty = True
        log.info("[%s port %d] %s: connected (%s)", client_ip, port, user.name, protocol)
        return session, None

    def release_session(self, session):
        session.refs -= 1
        if session.refs > 0:
            return
        # apps open and close connections all the time: keep the device "connected" for a minute
        asyncio.get_running_loop().call_later(PROXY_SESSION_LINGER, self._end_proxy_session, session)

    def _end_proxy_session(self, session):
        if session.refs > 0:
            return
        if session in session.user.sessions:
            session.user.sessions.discard(session)
            self.write_history(session)
            log.info("[%s] %s: disconnected (%s; sent %s, received %s)", session.ip, session.user.name,
                     session.platform, human(session.down), human(session.up))

    def _http_response(self, status, body):
        return (
            f"HTTP/1.1 {status}\r\nServer: nginx\r\nDate: {email.utils.formatdate(usegmt=True)}\r\n"
            f"Content-Type: text/html\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n"
        ).encode("ascii") + body

    async def _decoy(self, reader, writer, raw, bad_request=False):
        fallback = self.config.get("fallback", "")
        if fallback and not bad_request:
            host, _, port = fallback.rpartition(":")
            try:
                fr, fw = await asyncio.wait_for(asyncio.open_connection(host or "127.0.0.1", int(port)), 5)
            except (OSError, ValueError, asyncio.TimeoutError) as error:
                log.error("Fallback %s unreachable: %s", fallback, error)
            else:
                await relay(TCPStream(reader, writer, raw), TCPStream(fr, fw))
                return
        writer.write(self._http_response("400 Bad Request" if bad_request else "404 Not Found",
                                         BAD_REQUEST_BODY if bad_request else NOT_FOUND_BODY))
        await writer.drain()

    def _session_info(self, user, status, transport_tls, dns_info, egress_info, service_selection=None, service_udp=False):
        # A rejection must not invoke credential-producing transport adapters.
        # Cleartext keeps only compatibility capabilities, never account metadata.
        if status is not None or self.users.get(user.name) is not user:
            return {}
        info = dict(server_version=__version__, ipv6=self.has_ipv6, mux=1, smart_dns=dns_info)
        if not transport_tls:
            # Explicit legacy inner-link compatibility: echo the login name the
            # authenticated client already supplied, never quota or provisioning.
            if self.config.get("tls") is False and not user.require_named_egress:
                info["user"] = user.name
            return info
        if (self.smart_dns is not None and getattr(self.smart_dns, "provider", None) == "shecan"
                and not user.require_named_egress and user.smart_dns_client_choice):
            # Operator-declared provider, not a claim about live resolver health.
            info["smart_dns"] = dict(dns_info, provider="shecan")
        info.update(user.info(), updates=self.public_updates(), route_catalog=route_access.catalog(self, user))
        if self.service_policy is not None:
            info["service_routing"] = self.service_policy.catalog(user.name)
            info["service_routing_capabilities"] = self.service_policy.transport_capabilities(user.name,self.egress_registry)
        if service_selection is not None:
            info["service_routing_ack"] = service_selection.ack()
            if service_udp:
                info["service_udp_ack"] = {"version":1,"accepted":True}
        if not user.require_named_egress and egress_info is None and service_selection is None:
            info["transports"] = self.inbounds.transports(user.name)
        if egress_info is not None:
            info["egress"] = egress_info
        return info

    def _dns_negotiation(self, user, hello):
        requested = hello.get("smart_dns_mode", "inherit")
        allowed = user.smart_dns_client_choice
        configured = self.smart_dns is not None
        default = self.smart_dns.inherited_mode if configured else "off"
        info = {"version": 1, "mode": requested if requested in ("inherit", "on", "off") else "invalid",
                "configured": configured, "client_choice": allowed, "default_mode": default,
                "effective_mode": default if requested == "inherit" else requested if requested in ("on", "off") else "invalid"}
        if requested not in ("inherit", "on", "off"):
            return ST_BAD_REQUEST, info
        if requested != "inherit" and (not allowed or (requested == "on" and not configured)):
            return ST_FORBIDDEN, info
        return None, info

    def _egress_router_ready(self):
        # configure_helpers may still be applying the new upstream registry.
        # Never route a selected session against stale rules or a partial config.
        lock = getattr(self.router, "_lock", None)
        return self.router.config is self.config and not (lock and lock.locked())

    def _egress_negotiation(self, user, hello, transport_tls):
        if "egress_route" not in hello:
            return None, None
        info = {"version": 1, "accepted": False}
        try:
            requested = egress_name(hello["egress_route"])
        except EgressDenied:
            return ST_BAD_REQUEST, info
        if hello.get("smart_dns_mode", "inherit") != "inherit":
            return ST_BAD_REQUEST, info
        registry = self.egress_registry
        if (not transport_tls or registry is None or not self._egress_router_ready()
                or self.users.get(user.name) is not user):
            return ST_FORBIDDEN, info
        try:
            registry.policy.select(user.name, requested=requested,
                                   available_names=registry.available(self.router))
        except EgressDenied:
            return ST_FORBIDDEN, info
        return None, {"version": 1, "accepted": True, "route": requested,
                      "transport": "tcp-ip-tor-domain" if registry.domain_capable(requested)
                      else "tcp-ip-only"}

    def _service_negotiation(self, user, hello, transport_tls):
        if "service_routing" not in hello:
            return None, None
        if ("egress_route" in hello or hello.get("smart_dns_mode","inherit") != "inherit"):
            return ST_BAD_REQUEST, None
        if not transport_tls or self.service_policy is None or not self._egress_router_ready():
            return ST_FORBIDDEN, None
        try:
            return None, self.service_policy.negotiate(user.name, hello["service_routing"])
        except EgressDenied:
            return ST_FORBIDDEN, None

    def _service_udp_negotiation(self, hello, selection):
        if "service_udp_version" not in hello:
            return None, False
        if type(hello["service_udp_version"]) is not int or hello["service_udp_version"] != 1:
            return ST_BAD_REQUEST, False
        if selection is None or self.service_policy is None or not self.service_policy.allows_udp(selection):
            return ST_FORBIDDEN, False
        return None, True

    def _service_valid(self, session, user):
        return (getattr(session, "service_policy", None) is self.service_policy
                and getattr(session, "service_selection", None) is not None
                and self._egress_session_valid(session,user))

    async def _prepare_service_udp(self,user,session,payload):
        """One authenticated UDP stream, bound to one real DNS name and port.

        No numeric-host inference, arbitrary datagram routing, DNS proxy,
        SmartDNS, SOCKS/Tor sidecar, or transparent fallback. The kernel UDP
        socket is connected to exactly the validated numeric peer.
        """
        if not getattr(session,"service_udp",False) or not self._service_valid(session,user):
            raise BridgeError("service UDP unavailable",ST_FORBIDDEN)
        host,port,used=decode_address(payload)
        if used != len(payload) or host == gre.HOST or not 1<=port<=65535 or port in (53,853):
            raise BridgeError("service UDP requires one named application destination",ST_FORBIDDEN)
        policy=session.service_policy
        registry=session.egress_registry
        router=self.router
        try:
            route,name=policy.classify(session.service_selection,host)
            if route != DIRECT or not policy.allows_udp(session.service_selection):
                raise EgressDenied("route not authorized for UDP")
            rules=[r for r in router.rules if r.applies_to(user)]
            # Same domain ambiguity and mandatory route restrictions as TCP.
            if any(r.upstream != DIRECT and (r.suffixes or r.match(name)) for r in rules):
                raise EgressDenied("mandatory rule conflicts with direct UDP")
            registry.policy.select(user.name,requested=DIRECT,available_names=registry.available(router))
            if self.doh is not None:
                addresses=await self.doh.resolve(name)
            else:
                infos=await asyncio.get_running_loop().getaddrinfo(name,port,type=socket.SOCK_DGRAM)
                addresses=list(dict.fromkeys(x[4][0] for x in infos))
            if not self._service_valid(session,user):
                raise EgressDenied("service UDP revoked")
            if not addresses or any(not public_dns_address(str(ip)) for ip in addresses):
                raise EgressDenied("non-public or unresolved UDP peer")
            if any(r.match(str(ip),name) and r.upstream!=DIRECT for r in rules for ip in addresses):
                raise EgressDenied("resolved UDP peer conflicts with mandatory route")
            address=str(ipaddress.ip_address(addresses[0]))
            return name,port,address
        except EgressDenied:
            raise BridgeError("service UDP route denied",ST_FORBIDDEN) from None
        except (OSError,asyncio.TimeoutError,ValueError):
            raise BridgeError("service UDP resolution failed",ST_CONNECT_FAILED) from None

    async def _bind_service_udp(self,address,port,replies):
        # Connected kernel socket filters unrelated peers. Only this server-
        # provided literal destination is used, never a second client hint.
        class Receiver(asyncio.DatagramProtocol):
            def datagram_received(self,data,addr):
                try: replies.put_nowait(data)
                except asyncio.QueueFull: pass
            def connection_lost(self,exc):
                try: replies.put_nowait(None)
                except asyncio.QueueFull: pass
            def error_received(self,exc):
                try: replies.put_nowait(None)
                except asyncio.QueueFull: pass
        family=socket.AF_INET6 if ipaddress.ip_address(address).version==6 else socket.AF_INET
        transport,_=await asyncio.get_running_loop().create_datagram_endpoint(
            Receiver,remote_addr=(address,port),family=family)
        return transport

    async def _relay_service_udp(self,stream,user,session,payload):
        name,port,address=await self._prepare_service_udp(user,session,payload)
        queue=asyncio.Queue(maxsize=128)
        transport=None
        tasks=[]
        try:
            try:
                transport=await self._bind_service_udp(address,port,queue)
            except (OSError,asyncio.TimeoutError):
                raise BridgeError("service UDP socket unavailable",ST_CONNECT_FAILED) from None
            if not self._service_valid(session,user):
                raise BridgeError("service UDP revoked",ST_FORBIDDEN)
            await stream.session.send(MUX_REPLY,stream.sid,bytes([ST_OK]))
            async def uplink():
                while True:
                    frame=await asyncio.wait_for(stream.read_message(),UDP_IDLE_TIMEOUT)
                    if frame is None or len(frame)>MAX_DATAGRAM:
                        return
                    try:
                        host,dport,used=decode_address(frame)
                        # Exact canonical hostname+port on every packet.
                        route,canonical=session.service_policy.classify(session.service_selection,host)
                    except (BridgeError,EgressDenied):
                        return
                    data=frame[used:]
                    if (canonical!=name or dport!=port or route!=DIRECT or not 0<len(data)<=65507
                            or not self._service_valid(session,user)):
                        return
                    await self._account(user,len(data),user.speed_up,session,name)
                    if not self._service_valid(session,user):
                        return
                    transport.sendto(data)
            async def downlink():
                while True:
                    data=await queue.get()
                    if data is None or not self._service_valid(session,user):
                        return
                    message=encode_address(address,port)+data
                    if not 0<len(data)<=65507 or len(message)>MAX_DATAGRAM:
                        continue
                    await self._account(user,len(data),user.speed_down,session,name)
                    if not self._service_valid(session,user):
                        return
                    await stream.write_message(message)
            tasks=[asyncio.create_task(uplink()),asyncio.create_task(downlink())]
            done,_=await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
        finally:
            if transport is not None:
                transport.close()
            for task in tasks:
                if not task.done():
                    task.cancel()
            if tasks:
                await asyncio.gather(*tasks,return_exceptions=True)

    async def _open_service_route(self,user,host,port,client,session):
        # Service labels reflect the actual OPEN hostname, not an assertion
        # about the subsequent encrypted application protocol. No numeric
        # aliases, DNS relay, UDP, destination hints, or hidden fallback.
        if not self._service_valid(session,user) or host == gre.HOST or port in (53,853) or not 1 <= port <= 65535:
            raise BridgeError("service routing denied",ST_FORBIDDEN)
        registry=session.egress_registry
        router=self.router
        try:
            route, name=session.service_policy.classify(session.service_selection,host)
            if route == BLOCK:
                raise EgressDenied("service route blocked")
            selected=DIRECT if route == SMARTDNS else route
            rules=[r for r in router.rules if r.applies_to(user)]
            # Mandatory policy is conservative about encrypted co-hosted names.
            # Do not override a conflicting hostname rule with a service group.
            if any(r.suffixes and r.upstream != selected for r in rules):
                raise EgressDenied("conflicting mandatory domain policy")
            if any(r.match(name) and r.upstream != selected for r in rules):
                raise EgressDenied("mandatory route conflict")
            registry.policy.select(user.name,requested=selected,available_names=registry.available(router))
            if route == SMARTDNS:
                if (self.smart_dns is None or not user.smart_dns_client_choice or
                        not self.smart_dns.matches(name)):
                    raise EgressDenied("Smart DNS permission unavailable")
                addresses=await self.smart_dns.resolve(name)
            elif registry.domain_capable(selected):
                if port not in (80,443):
                    raise EgressDenied("Tor domain route only supports approved web TCP ports")
                addresses=[str(await registry.resolve_domain(router,user.name,requested=selected,hostname=canonical_tor_hostname(name)))]
            elif registry.endpoints.get(selected) is not None and registry.endpoints[selected].kind == "tor":
                raise EgressDenied("Tor domain resolution not approved")
            else:
                if self.doh is not None:
                    addresses=await self.doh.resolve(name)
                else:
                    infos=await asyncio.get_running_loop().getaddrinfo(name,port,type=socket.SOCK_STREAM)
                    addresses=list(dict.fromkeys(i[4][0] for i in infos))
            if not self._service_valid(session,user):
                raise EgressDenied("service grant revoked")
            # All returned addresses must be public and free of mandatory
            # routing conflicts; pin the same validated address to the connector.
            if not addresses or any(not public_dns_address(str(ip)) for ip in addresses):
                raise EgressDenied("non-public or unresolved destination")
            if any(r.match(str(ip),name) and r.upstream != selected for r in rules for ip in addresses):
                raise EgressDenied("resolved destination conflicts with routing rule")
            address=str(ipaddress.ip_address(addresses[0]))
            async def direct():
                return await asyncio.wait_for(asyncio.open_connection(address,port),CONNECT_TIMEOUT)
            tr,tw=await registry.connect(router,user.name,validated_ip=address,port=port,requested=selected,open_direct=direct)
        except EgressDenied:
            raise BridgeError("service route denied or unavailable",ST_FORBIDDEN) from None
        except (OSError,asyncio.TimeoutError,asyncio.IncompleteReadError,ValueError):
            raise BridgeError("service route connection failed",ST_CONNECT_FAILED) from None
        if not self._service_valid(session,user):
            close_writer(tw)
            raise BridgeError("service route revoked",ST_FORBIDDEN)
        return client,TCPStream(tr,tw),name,False

    def _egress_session_valid(self, session, user):
        return (session is not None and session.user is user
                and session.egress_registry is not None
                and session.egress_registry is self.egress_registry
                and self._egress_router_ready()
                and self.users.get(user.name) is user and user.block_status() is None
                and session in user.sessions and not getattr(session.mux, "closed", True))

    async def _resolve_egress_domain(self, user, host, port, session):
        if (session.egress_transport != "tcp-ip-tor-domain"
                or not session.egress_registry.domain_capable(session.egress_route)
                or port not in (80, 443)):
            raise BridgeError("named Tor domain mode is not approved", ST_FORBIDDEN)
        try:
            name = canonical_tor_hostname(host)
            selected = session.egress_route
            router = self.router
            rules = [rule for rule in router.rules if rule.applies_to(user)]
            # SOCKS destination is a client claim. We cannot prove the eventual
            # application hostname inside opaque/encrypted TCP. Deny ambiguous
            # domain policies rather than letting a possible blocked/co-hosted
            # name or conflicting route escape through a permitted alias.
            if any(rule.suffixes and rule.upstream != selected for rule in rules):
                raise EgressDenied("ambiguous or conflicting domain policy")
            forced = selected if any(rule.match(name) for rule in rules) else None
            target = await session.egress_registry.resolve_domain(
                router, user.name, requested=selected, hostname=name, forced_route=forced)
            target = public_tor_address(target)
            if not self._egress_session_valid(session, user):
                raise EgressDenied("named egress session revoked")
            # A returned IP may itself be blocked even if the domain was
            # permitted. Check *all* applicable matches; conflict denies.
            matches = [rule.upstream for rule in rules if rule.match(str(target), name)]
            if any(route != selected for route in matches):
                raise EgressDenied("domain or resolved address route denied")
            return target, selected if matches else None
        except EgressDenied:
            raise BridgeError("named Tor domain denied or unresolved", ST_FORBIDDEN) from None

    async def _open_egress_route(self, user, host, port, client, session):
        if not self._egress_session_valid(session, user):
            raise BridgeError("named egress session revoked", ST_FORBIDDEN)
        # Ordinary DNS and GRE are separate from the authorized TCP stream.
        if host == gre.HOST or port in (53, 853) or "%" in host or not 1 <= port <= 65535:
            raise BridgeError("unsupported named egress destination", ST_FORBIDDEN)
        router = self.router
        is_domain = False
        try:
            target = ipaddress.ip_address(host)
        except ValueError:
            is_domain = True
            target, forced = await self._resolve_egress_domain(user, host, port, session)
        if not is_domain:
            if self.config.get("allow_private") is not True and not is_public_ip(str(target)):
                raise BridgeError("private/local address forbidden", ST_FORBIDDEN)
            # Numeric destinations cannot attest to a domain routing rule.
            if router.wants_sniff(host, user):
                raise BridgeError("named egress cannot prove applicable domain route", ST_FORBIDDEN)
            forced = next((rule.upstream for rule in router.rules
                           if rule.applies_to(user) and rule.match(host)), None)
        addr = str(target)
        async def direct():
            if is_domain:
                raise EgressDenied("named Tor domain cannot use a direct connector")
            return await asyncio.wait_for(asyncio.open_connection(addr, port), CONNECT_TIMEOUT)
        try:
            tr, tw = await session.egress_registry.connect(
                router, user.name, validated_ip=addr, port=port,
                requested=session.egress_route, forced_route=forced, open_direct=direct)
        except EgressDenied:
            raise BridgeError("named egress denied or unavailable", ST_FORBIDDEN) from None
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            raise BridgeError("approved egress connection failed", ST_CONNECT_FAILED) from None
        # A configuration/permission reload can occur during resolution/connect.
        if not self._egress_session_valid(session, user):
            close_writer(tw)
            raise BridgeError("named egress session revoked", ST_FORBIDDEN)
        return client, TCPStream(tr, tw), host, False

    def _smart_dns_for(self, session=None):
        """Explicit choice is scoped to a negotiated session, never another user."""
        generation = getattr(session, "smart_dns_generation", None)
        if generation is not None and generation != self.smart_dns_generation:
            raise OSError("Smart DNS policy changed; reconnect required")
        mode = getattr(session, "smart_dns_mode", "inherit")
        if mode == "inherit":
            return self.smart_dns if self.smart_dns is not None and self.smart_dns.inherited_mode == "on" else None
        if not session.user.smart_dns_client_choice:
            raise OSError("Smart DNS session permission revoked")
        if mode == "off":
            return None
        if mode != "on" or self.smart_dns is None:
            raise OSError("Smart DNS session unavailable")
        return self.smart_dns

    async def _lookup(self, host, port, kind=socket.SOCK_STREAM, session=None):
        """Addresses for a destination: DoH when "dns_mode" is "doh", else the system resolver."""
        smart_dns = self._smart_dns_for(session)
        if smart_dns is not None and smart_dns.matches(host):
            return await smart_dns.resolve(host)
        if self.doh is not None:
            return await self.doh.resolve(host)
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=kind)
        return list(dict.fromkeys(info[4][0] for info in infos))

    async def _open_target(self, host, port, session=None):
        generation = self.smart_dns_generation
        try:
            ips = await self._lookup(host, port, session=session)
            if generation != self.smart_dns_generation:
                raise OSError("Smart DNS policy changed; reconnect required")
        except OSError as error:
            raise BridgeError(f"cannot resolve {host}: {error}", ST_CONNECT_FAILED)
        if not self.config.get("allow_private", False):
            ips = [ip for ip in ips if is_public_ip(ip)]
            if not ips:
                raise BridgeError(f"{host} is a private/local address", ST_FORBIDDEN)
        last_error = None
        for ip in ips:
            try:
                if generation != self.smart_dns_generation:
                    raise BridgeError("Smart DNS policy changed; reconnect required", ST_FORBIDDEN)
                reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), CONNECT_TIMEOUT)
                if generation != self.smart_dns_generation:
                    close_writer(writer)
                    raise BridgeError("Smart DNS policy changed; reconnect required", ST_FORBIDDEN)
                return reader, writer
            except BridgeError:
                raise
            except (OSError, asyncio.TimeoutError) as error:
                last_error = error
        raise BridgeError(f"cannot reach {host}:{port}: {last_error}", ST_CONNECT_FAILED)

    async def configure_helpers(self):
        """Upstream VPNs and the WireGuard server (child processes); errors are logged, never fatal."""
        try:
            await self.router.configure(self.config)
        except Exception as error:  # noqa: BLE001 - a bad upstream must not stop the bridge
            log.exception("Upstreams: %s", error)
        try:
            await self.wireguard.configure(self.config, self.router.app_dir, self.data_dir)
        except Exception as error:  # noqa: BLE001
            log.exception("WireGuard: %s", error)
        try:
            await self.vpnservers.configure(self.config, self.data_dir)
        except Exception as error:  # noqa: BLE001
            log.exception("VPN servers: %s", error)
        try:
            await self.engine.configure(self.config, self.router.app_dir, self.data_dir)
        except Exception as error:  # noqa: BLE001 - Reality/Hysteria2 must never stop the bridge
            log.exception("Engine: %s", error)

    async def _handle_internal_socks(self, reader, writer):
        """Connections of WireGuard peers, from the WireGuard process on 127.0.0.1."""
        try:
            first = await asyncio.wait_for(reader.read(4096), HEAD_TIMEOUT)
            if first and first[0] == 5:
                await self.inbounds.socks_conn(reader, writer, first, "WireGuard", INTERNAL_PORT, "wireguard")
        except (BridgeError, asyncio.IncompleteReadError, asyncio.TimeoutError, OSError, ValueError):
            pass
        finally:
            close_writer(writer)

    async def open_route(self, user, host, port, client, reply=None, session=None):
        """Connect to host:port by the way out the routing rules choose for this user.

        Returns (client, target stream, name for statistics, replied). When a rule could match the
        server name hidden behind an IP address, `reply` (the "connected" answer) is sent first so
        the client sends its TLS ClientHello / HTTP request, and the name is read from it."""
        if getattr(session, "service_selection", None) is not None:
            return await self._open_service_route(user, host, port, client, session)
        if getattr(session, "egress_route", None) is not None:
            return await self._open_egress_route(user, host, port, client, session)
        if user.require_named_egress:
            raise BridgeError("select an approved named route", ST_FORBIDDEN)

        async def direct():
            # Older/standard protocol paths keep the original direct connector contract.
            if getattr(session, "smart_dns_mode", "inherit") == "inherit":
                self._smart_dns_for(session)  # reject stale negotiated generation
                return await self._open_target(host, port)
            return await self._open_target(host, port, session=session)

        if host == gre.HOST:
            if not self.config.get("pptp_relay", True):
                raise BridgeError("PPTP (GRE) relay is turned off on this bridge", ST_FORBIDDEN)
            allow_private = self.config.get("allow_private", False)
            try:
                self.gre._open()
            except gre.GreError as error:
                raise BridgeError(str(error), ST_CONNECT_FAILED)
            return client, self.gre.stream(lambda ip: allow_private or is_public_ip(ip)), host, False
        router = self.router
        if not router.active:
            tr, tw = await direct()
            return client, TCPStream(tr, tw), host, False
        replied = False
        sniffed = None
        if router.wants_sniff(host, user):
            if reply is not None:
                await reply()
                replied = True
            client = PeekStream(client)
            sniffed = sniff_host(await client.peek())
        name, by_name = router.decide(host, user, sniffed)
        target = sniffed if by_name else host
        try:
            if name == BLOCK:
                raise BridgeError(f"{target} is blocked by a routing rule", ST_FORBIDDEN)
            upstream = router.get(name) if name != DIRECT else None
            if name != DIRECT and (upstream is None or upstream.error):
                problem = upstream.error if upstream else "not defined"
                if self.config.get("upstream_fallback", "block") != "direct":
                    raise BridgeError(f"upstream '{name}' for {target}: {problem}", ST_CONNECT_FAILED)
                upstream = None
            if upstream is None:
                tr, tw = await direct()
            else:
                try:
                    literal = ipaddress.ip_address(target)
                except ValueError:
                    literal = None
                if literal is not None and not self.config.get("allow_private", False) \
                        and not is_public_ip(str(literal)):
                    raise BridgeError(f"{target} is a private/local address", ST_FORBIDDEN)
                try:
                    tr, tw = await upstream.open_tcp(target, port)
                except UpstreamError as error:
                    if self.config.get("upstream_fallback", "block") != "direct":
                        raise BridgeError(str(error), ST_CONNECT_FAILED)
                    log.info("%s; going direct", error)
                    tr, tw = await direct()
                log.debug("%s -> %s:%d via %s", user.name, target, port, name)
        except BridgeError as error:
            if replied:
                log.info("%s -> %s:%d: %s", user.name, target, port, error)
                client.close()
                raise ConnectionResetError(str(error))
            raise
        return client, TCPStream(tr, tw), target, replied

    # ---------------------------------------------------------- client updates
    def _updates_dir(self):
        base = os.path.dirname(os.path.abspath(self.config_path))
        return os.path.join(base, self.config.get("data_dir", "bridge_data"), "updates")

    def public_updates(self):
        result = {}
        for platform, entry in (self.config.get("client_updates") or {}).items():
            if entry.get("version") and entry.get("file"):
                result[platform] = {k: entry.get(k) for k in ("version", "min_version", "size", "sha256", "notes")}
        return result

    async def _send_update(self, ws, platform, user, client_ip):
        entry = (self.config.get("client_updates") or {}).get(platform)
        path = os.path.join(self._updates_dir(), os.path.basename(entry["file"])) if entry and entry.get("file") else None
        if not path or not os.path.isfile(path):
            await ws.write_message(bytes([ST_BAD_REQUEST]))
            return
        header = {k: entry.get(k) for k in ("version", "min_version", "size", "sha256", "notes")}
        header["platform"] = platform
        header["filename"] = os.path.basename(path)
        header["size"] = os.path.getsize(path)
        await ws.write_message(bytes([ST_OK]) + json.dumps(header).encode("utf-8"))
        log.info("[%s] %s: sending %s update %s", client_ip, user.name, platform, entry.get("version"))
        loop = asyncio.get_running_loop()
        with open(path, "rb") as f:
            while True:
                chunk = await loop.run_in_executor(None, f.read, 256 * 1024)
                if not chunk:
                    break
                await ws.write_message(chunk)
        ws.close()

    async def _account(self, user, n, limiter, session=None, host=None):
        if getattr(session, "service_selection", None) is not None:
            if not self._service_valid(session,user):
                raise LimitReached()
        elif user.require_named_egress and (not getattr(session, "egress_route", None) or not self._egress_session_valid(session, user)):
            raise LimitReached()
        upload = limiter is user.speed_up
        user.add_traffic(n, upload)
        if host is not None:
            user.add_destination(host, n)
        if upload:
            self.total_up += n
        else:
            self.total_down += n
        if session is not None:
            if upload:
                session.up += n
            else:
                session.down += n
        self.usage_dirty = True
        if user.quota and user.used >= user.quota:
            log.info("User %s reached quota", user.name)
            user.close_all()
            raise LimitReached()
        await limiter.consume(n)

    async def _resolve_udp(self, host, port, cache, session=None):
        # P0 direct TCP only: don't leak scoped UDP queries to the default resolver.
        generation = self.smart_dns_generation
        smart_dns = self._smart_dns_for(session)
        if smart_dns is not None and smart_dns.matches(host):
            return None
        key = (host, port)
        if key not in cache:
            if len(cache) > 256:
                cache.clear()
            if self.doh is not None:
                addrs = [(ip, port) for ip in await self.doh.resolve(host)]
            else:
                loop = asyncio.get_running_loop()
                infos = await loop.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
                addrs = [info[4] for info in infos]
            if not self.config.get("allow_private", False):
                addrs = [a for a in addrs if is_public_ip(a[0])]
            if generation != self.smart_dns_generation:
                raise OSError("Smart DNS policy changed; reconnect required")
            cache[key] = addrs[0] if addrs else None
        return cache[key]

    async def _relay_udp(self, ws, user, client_ip, session=None):
        """One WS message = one datagram (ADDRESS + DATA) in both directions."""
        loop = asyncio.get_running_loop()
        replies = asyncio.Queue(maxsize=512)

        class Receiver(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                try:
                    replies.put_nowait((data, addr))
                except asyncio.QueueFull:
                    pass  # like a real network: drop when the client is too slow

        sockets = {}

        async def sock_for(family):
            if family not in sockets:
                local = ("::", 0) if family == socket.AF_INET6 else ("0.0.0.0", 0)
                transport, _ = await loop.create_datagram_endpoint(Receiver, local_addr=local, family=family)
                sockets[family] = transport
            return sockets[family]

        last_activity = [time.monotonic()]

        async def watchdog():
            while time.monotonic() - last_activity[0] < UDP_IDLE_TIMEOUT:
                await asyncio.sleep(15)
            ws.close()

        async def downlink():
            while True:
                data, addr = await replies.get()
                last_activity[0] = time.monotonic()
                await self._account(user, len(data), user.speed_down, session)
                ip = addr[0]
                if ip.startswith("::ffff:"):
                    ip = ip[7:]
                await ws.write_message(encode_address(ip, addr[1]) + data)

        router = self.router
        associations = {}     # upstream name -> SocksUdp (None while unusable)
        retry_at = {}

        def upstream_reply(data, addr):
            try:
                replies.put_nowait((data, addr))
            except asyncio.QueueFull:
                pass

        async def send_upstream(name, host, dport, payload):
            upstream = router.get(name)
            if upstream is None or not upstream.udp or upstream.error:
                return False
            association = associations.get(name)
            if association is None or association.closed:
                if time.monotonic() < retry_at.get(name, 0):
                    return False
                try:
                    association = associations[name] = await upstream.open_udp(upstream_reply)
                except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, UpstreamError) as error:
                    log.info("%s: UDP through upstream '%s' failed: %s", user.name, name, error)
                    retry_at[name] = time.monotonic() + 10
                    return False
                if association is None:
                    return False
            association.send(host, dport, payload)
            return True

        cache = {}
        sender = asyncio.ensure_future(downlink())
        idle = asyncio.ensure_future(watchdog())
        try:
            while not sender.done():
                message = await ws.read_message()
                if message is None:
                    break
                last_activity[0] = time.monotonic()
                host, dport, offset = decode_address(message)
                payload = message[offset:]
                if router.active:
                    name = router.choose(host, user)
                    if name == BLOCK:
                        continue
                    if name != DIRECT and (router.get(name) is not None
                                           or self.config.get("upstream_fallback", "block") != "direct"):
                        try:
                            literal = ipaddress.ip_address(host)
                        except ValueError:
                            literal = None
                        if literal is not None and not self.config.get("allow_private", False) \
                                and not is_public_ip(host):
                            continue
                        await self._account(user, len(payload), user.speed_up, session)
                        await send_upstream(name, host, dport, payload)
                        continue
                try:
                    target = await self._resolve_udp(host, dport, cache, session=session)
                except OSError:
                    continue
                if target is None:
                    continue
                await self._account(user, len(payload), user.speed_up, session)
                family = socket.AF_INET6 if ":" in target[0] else socket.AF_INET
                try:
                    (await sock_for(family)).sendto(payload, target)
                except OSError:
                    continue
        except LimitReached:
            pass
        finally:
            sender.cancel()
            idle.cancel()
            for transport in sockets.values():
                transport.close()
            for association in associations.values():
                if association is not None:
                    association.close()
            ws.close()
            await asyncio.gather(sender, idle, return_exceptions=True)

    async def _edge_reject(self, writer):
        # Never forward any secret-bearing traffic (including failed user login)
        # to the configurable legacy decoy/fallback backend.
        writer.write(self._http_response("404 Not Found", NOT_FOUND_BODY))
        await writer.drain()

    async def _handle(self, port, reader, writer):
        peer = writer.get_extra_info("peername") or ("?", 0)
        client_ip = peer[0]
        user = None
        ws = None
        task = asyncio.current_task()
        self.edge_connections[task] = writer
        generation = self.edge_admission_generation
        edge = self.trusted_edge
        protected = edge is not None and port in edge.ports
        transport_tls = writer.get_extra_info("ssl_object") is not None
        try:
            if self.edge_admission_failed:
                return
            if protected:
                edge.admits_peer(client_ip, transport_tls=transport_tls)
            try:
                first = await asyncio.wait_for(reader.read(4096), HEAD_TIMEOUT)
            except (asyncio.TimeoutError, OSError, ssl.SSLError):
                return
            if not first:
                return
            if generation != self.edge_admission_generation or self.edge_admission_failed:
                return
            if not protected:
                stream = TCPStream(reader, writer)
                first = await self.inbounds.protocol_prefix(stream, first)
                if await self.inbounds.serve_tls_stream(stream, first, client_ip, port):
                    return
            try:
                raw = await asyncio.wait_for(read_http_head(reader, initial=first), HEAD_TIMEOUT)
            except (asyncio.TimeoutError, OSError, ssl.SSLError):
                return
            if raw is None:
                return
            if generation != self.edge_admission_generation or self.edge_admission_failed:
                return
            if protected:
                try:
                    client_ip = edge.admit(raw, client_ip, transport_tls=transport_tls)
                except TrustedEdgeDenied:
                    await self._edge_reject(writer)
                    return
            parts, headers, extra = parse_http_head(raw)
            if not protected and EDGE_AUTH_HEADER in headers:
                await self._edge_reject(writer)
                return
            # Direct peers never obtain an identity from untrusted HTTP headers.
            if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
                if protected:
                    await self._edge_reject(writer)
                else:
                    await self._decoy(reader, writer, raw, bad_request=True)
                return
            # Chrome needs the standard 407 challenge before it sends proxy credentials.
            if not protected and self.inbounds.enabled("http") and self.inbounds.is_proxy_request(parts):
                await self.inbounds.http_conn(reader, writer, parts, headers, raw, extra, client_ip, port)
                return
            path_ok = not self.config.get("path") or parts[1].split("?", 1)[0] == self.config["path"]
            is_upgrade = (
                parts[0] == "GET" and headers.get("upgrade", "").lower() == "websocket"
                and headers.get("sec-websocket-key")
            )
            user, reason = self._authenticate(headers, port) if (path_ok and is_upgrade) else (None, None)
            ws_path = self.config.get("ws_path") or "/tapik"
            if not protected and user is None and is_upgrade and parts[1].split("?", 1)[0] == ws_path \
                    and (self.inbounds.enabled("vless") or self.inbounds.enabled("trojan")):
                await self._serve_ws_proxy(reader, writer, headers, extra, client_ip, port)
                return
            if user is None:
                if reason:
                    log.warning("[%s port %d] rejected: %s", client_ip, port, reason)
                if protected:
                    await self._edge_reject(writer)
                else:
                    await self._decoy(reader, writer, raw)
                return

            authenticated_password = user.password
            writer.write((
                "HTTP/1.1 101 Switching Protocols\r\nServer: nginx\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {ws_accept(headers['sec-websocket-key'])}\r\n\r\n"
            ).encode("ascii"))
            await writer.drain()
            ws = WSStream(reader, writer, is_client=False, initial=extra)
            request = await asyncio.wait_for(ws.read_message(), HEAD_TIMEOUT)
            if generation != self.edge_admission_generation or self.edge_admission_failed:
                return
            if not request:
                return
            if (self.users.get(user.name) is not user or user.password != authenticated_password
                    or (user.ports and port not in user.ports)):
                return
            cmd = request[0]
            user.last_seen = time.time()
            user.last_ip = client_ip
            self.usage_dirty = True

            status = user.block_status()
            if status is None and user.max_connections and len(user.streams) >= user.max_connections \
                    and cmd in (CMD_CONNECT, CMD_UDP):
                status = ST_TOO_MANY
            if cmd == CMD_MUX:
                await self._serve_mux(ws, user, status, request, client_ip, port,
                                      transport_tls=transport_tls)
                return
            if cmd == CMD_PING:
                client = {}
                if len(request) > 1:
                    try:
                        client = json.loads(request[1:].decode("utf-8"))
                    except ValueError:
                        client = {}
                if not isinstance(client, dict):
                    client = {}
                dns_status, dns_info = self._dns_negotiation(user, client)
                egress_status, egress_info = self._egress_negotiation(
                    user, client, transport_tls)
                service_status, service_selection = self._service_negotiation(user,client,transport_tls)
                udp_status, service_udp = self._service_udp_negotiation(client,service_selection)
                if status is None:
                    status = next((x for x in (dns_status,egress_status,service_status,udp_status) if x is not None),None)
                device = str(client.get("device", ""))[:64] or f"{client_ip}/{str(client.get('client', '?'))[:20]}"
                if status is None and device in user.blocked_devices:
                    status = ST_DEVICE_BLOCKED
                info = self._session_info(user, status, transport_tls, dns_info, egress_info, service_selection, service_udp)
                await ws.write_message(bytes([status if status is not None else ST_OK]) + json.dumps(info).encode("utf-8"))
                log.info("[%s port %d] %s: check ok (%s %s)", client_ip, port, user.name,
                         client.get("client", "?"), client.get("version", "?"))
                return
            if cmd == CMD_UPDATE:
                if status in (ST_DISABLED, ST_EXPIRED):
                    await ws.write_message(bytes([status]))
                    return
                await self._send_update(ws, request[1:].decode("utf-8", errors="replace").strip(), user, client_ip)
                return
            if cmd not in (CMD_CONNECT, CMD_UDP):
                await ws.write_message(bytes([ST_BAD_REQUEST]))
                return
            # Legacy frames carry no stable device ID. Refuse them for accounts
            # requiring device enforcement rather than silently bypassing policy.
            if status is None and user.require_named_egress:
                status = ST_FORBIDDEN
            if status is None and (user.max_devices or user.blocked_devices):
                status = ST_TOO_MANY_DEVICES if user.max_devices else ST_DEVICE_BLOCKED
            if status is not None:
                await ws.write_message(bytes([status]))
                return

            if cmd == CMD_UDP:
                await ws.write_message(bytes([ST_OK]))
                user.streams.add(ws)
                await self._relay_udp(ws, user, client_ip)
                return

            host, target_port, _ = decode_address(request, 1)
            try:
                client, target, host, replied = await self.open_route(
                    user, host, target_port, ws, lambda: ws.write_message(bytes([ST_OK])))
            except BridgeError as error:
                log.info("[%s] %s -> %s:%d: %s", client_ip, user.name, host, target_port, error)
                await ws.write_message(bytes([error.status or ST_CONNECT_FAILED]))
                return
            if not replied:
                await ws.write_message(bytes([ST_OK]))
            log.debug("[%s] %s -> %s:%d", client_ip, user.name, host, target_port)

            user.streams.add(ws)
            await relay(client, target,
                        hook_a_to_b=lambda n: self._account(user, n, user.speed_up, None, host),
                        hook_b_to_a=lambda n: self._account(user, n, user.speed_down, None, host))
        except (BridgeError, asyncio.IncompleteReadError, asyncio.TimeoutError, OSError, ssl.SSLError, ValueError):
            pass
        finally:
            if user is not None and ws is not None:
                user.streams.discard(ws)
            self.edge_connections.pop(task, None)
            close_writer(writer)

    async def _serve_ws_proxy(self, reader, writer, headers, extra, client_ip, port):
        """VLESS or Trojan inside a WebSocket (the ws_path)."""
        writer.write((
            "HTTP/1.1 101 Switching Protocols\r\nServer: nginx\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {ws_accept(headers['sec-websocket-key'])}\r\n\r\n"
        ).encode("ascii"))
        await writer.drain()
        ws = WSStream(reader, writer, is_client=False, initial=extra)
        early = b""
        protocol = headers.get("sec-websocket-protocol", "")
        if protocol:  # Xray / sing-box early data: base64url in Sec-WebSocket-Protocol
            try:
                early = base64.urlsafe_b64decode(protocol + "=" * (-len(protocol) % 4))
            except ValueError:
                early = b""
        first = early or await asyncio.wait_for(ws.read(), HEAD_TIMEOUT)
        first = await self.inbounds.protocol_prefix(ws, first)
        if not first or not await self.inbounds.serve_tls_stream(ws, first, client_ip, port):
            ws.close()

    async def _handle_proxy(self, port, reader, writer):
        """Plain proxy port: SOCKS5 or HTTP proxy, chosen by the first byte."""
        peer = writer.get_extra_info("peername") or ("?", 0)
        client_ip = peer[0]
        task = asyncio.current_task()
        self.edge_connections[task] = writer
        generation = self.edge_admission_generation
        try:
            if (self.edge_admission_failed or (self.trusted_edge is not None and port in self.trusted_edge.ports)):
                return
            first = await asyncio.wait_for(reader.read(4096), HEAD_TIMEOUT)
            if not first or generation != self.edge_admission_generation or self.edge_admission_failed:
                return
            if first[0] == 5 and self.inbounds.enabled("socks"):
                await self.inbounds.socks_conn(reader, writer, first, client_ip, port)
                return
            raw = await asyncio.wait_for(read_http_head(reader, initial=first), HEAD_TIMEOUT)
            if raw is None:
                return
            if generation != self.edge_admission_generation or self.edge_admission_failed:
                return
            parts, headers, extra = parse_http_head(raw)
            if EDGE_AUTH_HEADER in headers:
                await self._edge_reject(writer)
                return
            if self.inbounds.enabled("http") and self.inbounds.is_proxy_request(parts):
                await self.inbounds.http_conn(reader, writer, parts, headers, raw, extra, client_ip, port)
                return
            await self._decoy(reader, writer, raw)
        except (BridgeError, asyncio.IncompleteReadError, asyncio.TimeoutError, OSError, ValueError):
            pass
        finally:
            self.edge_connections.pop(task, None)
            close_writer(writer)

    # ---------------------------------------------------------- multiplexed sessions
    async def _serve_mux(self, ws, user, status, request, client_ip, port, transport_tls=False):
        hello = {}
        try:
            hello = json.loads(request[1:].decode("utf-8")) if len(request) > 1 else {}
        except ValueError:
            pass
        if not isinstance(hello, dict):
            hello = {}
        session = Session(user, None, client_ip, port, hello)
        session.smart_dns_generation = self.smart_dns_generation
        dns_status, dns_info = self._dns_negotiation(user, hello)
        egress_status, egress_info = self._egress_negotiation(user, hello, transport_tls)
        service_status,service_selection=self._service_negotiation(user,hello,transport_tls)
        udp_status,service_udp=self._service_udp_negotiation(hello,service_selection)
        if status is None:
            status=next((x for x in (dns_status,egress_status,service_status,udp_status) if x is not None),None)
        if status is None and service_selection is not None:
            session.service_selection=service_selection
            session.service_udp=service_udp
            session.service_policy=self.service_policy
            session.egress_registry=self.egress_registry
        if status is None and egress_info is not None:
            session.egress_route = egress_info["route"]
            session.egress_registry = self.egress_registry
            session.egress_transport = egress_info["transport"]
        if status is None and user.require_named_egress and session.egress_route is None and session.service_selection is None:
            status = ST_FORBIDDEN
        if status is None and session.device in user.blocked_devices:
            status = ST_DEVICE_BLOCKED
        if status is None:
            # the same device connecting again replaces its previous connection
            for old in [s for s in user.sessions if s.device == session.device]:
                old.close()
                user.sessions.discard(old)
            devices = {s.device for s in user.sessions}
            if user.max_devices and len(devices) >= user.max_devices:
                status = ST_TOO_MANY_DEVICES
        info = self._session_info(user, status, transport_tls, dns_info, egress_info, service_selection, service_udp)
        await ws.write_message(bytes([status if status is not None else ST_OK]) + json.dumps(info).encode("utf-8"))
        label = f"{session.platform} {session.version}" + (f", {session.name}" if session.name else "")
        if status is not None:
            if status in (ST_TOO_MANY_DEVICES, ST_DEVICE_BLOCKED):
                log.warning("[%s port %d] %s: refused (%s): %s", client_ip, port, user.name, label,
                            STATUS_TEXT.get(status, status))
                self.write_history(session, STATUS_TEXT.get(status, str(status)))
            return
        log.info("[%s port %d] %s: connected (%s)", client_ip, port, user.name, label)

        async def on_open(stream, payload):
            await self._mux_stream(stream, payload, user, client_ip, session)

        if session.smart_dns_generation != self.smart_dns_generation or (session.service_selection is not None and session.service_policy is not self.service_policy):
            return  # config reloaded during the acknowledgement; reconnect
        session.smart_dns_mode = dns_info["mode"]
        session.mux = MuxSession(ws, is_client=False, on_open=on_open, idle_timeout=SERVER_IDLE_TIMEOUT)
        user.sessions.add(session)
        try:
            await session.mux.run()
        finally:
            user.sessions.discard(session)
            await session.mux.wait_closed()
            self.write_history(session)
            log.info("[%s] %s: disconnected (%s; sent %s, received %s)", client_ip, user.name, label,
                     human(session.down), human(session.up))

    async def _mux_stream(self, stream, payload, user, client_ip, session=None):
        target = None
        mux = stream.session
        user.streams.add(stream)
        try:
            status = user.block_status()
            if self.users.get(user.name) is not user:
                status = ST_DISABLED
            if status is None and user.max_connections and len(user.streams) > user.max_connections:
                status = ST_TOO_MANY
            if status is None and getattr(session, "smart_dns_generation", None) is not None:
                try:
                    self._smart_dns_for(session)
                except OSError:
                    status = ST_FORBIDDEN
            if status is None and getattr(session, "service_selection", None) is not None:
                if (stream.udp and not session.service_udp) or not self._service_valid(session,user):
                    status=ST_FORBIDDEN
            elif status is None and user.require_named_egress and getattr(session, "egress_route", None) is None:
                status = ST_FORBIDDEN
            if status is None and getattr(session, "egress_route", None) is not None:
                if stream.udp or not self._egress_session_valid(session, user):
                    status = ST_FORBIDDEN
            if status is not None:
                stream.close_sent = True
                await mux.send(MUX_REPLY, stream.sid, bytes([status]))
                return
            if stream.udp:
                if getattr(session,"service_selection",None) is not None:
                    try:
                        await self._relay_service_udp(stream,user,session,payload)
                    except BridgeError as error:
                        stream.close_sent = True
                        await mux.send(MUX_REPLY,stream.sid,bytes([error.status or ST_CONNECT_FAILED]))
                    except (OSError,asyncio.TimeoutError,LimitReached):
                        # A connected association cannot fall back to legacy UDP.
                        pass
                    return
                await mux.send(MUX_REPLY, stream.sid, bytes([ST_OK]))
                await self._relay_udp(stream, user, client_ip, session)
                return
            try:
                host, target_port, used = decode_address(payload)
                if getattr(session,"service_selection",None) is not None and used != len(payload):
                    raise BridgeError("unexpected service route metadata",ST_BAD_REQUEST)
                client, target, host, replied = await self.open_route(
                    user, host, target_port, stream, lambda: mux.send(MUX_REPLY, stream.sid, bytes([ST_OK])), session=session)
            except BridgeError as error:
                log.info("[%s] %s: %s", client_ip, user.name, error)
                stream.close_sent = True
                await mux.send(MUX_REPLY, stream.sid, bytes([error.status or ST_CONNECT_FAILED]))
                return
            if not replied:
                await mux.send(MUX_REPLY, stream.sid, bytes([ST_OK]))
            log.debug("[%s] %s -> %s:%d", client_ip, user.name, host, target_port)
            await relay(client, target,
                        hook_a_to_b=lambda n: self._account(user, n, user.speed_up, session, host),
                        hook_b_to_a=lambda n: self._account(user, n, user.speed_down, session, host))
        except (BridgeError, ConnectionError, OSError, asyncio.IncompleteReadError, LimitReached):
            pass
        finally:
            if target is not None and (getattr(session, "egress_route", None) is not None or getattr(session, "service_selection", None) is not None):
                target.close()  # includes cancellation during the connected acknowledgement
            user.streams.discard(stream)
            stream.close()

    # ---------------------------------------------------------- run
    async def run(self):
        cfg = self._read_config()
        self.config_mtime = os.path.getmtime(self.config_path)
        base = os.path.dirname(os.path.abspath(self.config_path))
        data_dir = os.path.join(base, cfg.get("data_dir", "bridge_data"))
        os.makedirs(data_dir, exist_ok=True)
        self.usage_path = os.path.join(data_dir, "usage.json")
        self.live_path = os.path.join(data_dir, LIVE_FILE)
        self.history_path = os.path.join(data_dir, HISTORY_FILE)
        self.control_dir = os.path.join(data_dir, CONTROL_DIR)
        os.makedirs(self.control_dir, exist_ok=True)
        self.has_ipv6 = detect_ipv6()
        self.listen_host = cfg.get("listen", "0.0.0.0")
        self.apply_config(cfg, initial=True)
        self.data_dir = self.router.data_dir = data_dir
        await self.configure_helpers()
        if cfg.get("tls", True):
            cert = cfg.get("cert") or os.path.join(data_dir, "bridge_cert.pem")
            key = cfg.get("key") or os.path.join(data_dir, "bridge_key.pem")
            if not cfg.get("cert") and not (os.path.exists(cert) and os.path.exists(key)):
                log.info("Generating self-signed certificate in %s", data_dir)
                generate_cert(cert, key, cfg.get("cert_name") or "localhost")
            self.ssl_context, fp = build_ssl_context(cert, key)
            log.info("Certificate SHA-256 fingerprint: %s", fp)
        else:
            log.warning("TLS off: use only behind a CDN/reverse proxy that adds TLS, or for local tests.")
        log.info("IPv6 on this server: %s", "yes" if self.has_ipv6 else "no (clients reject IPv6 locally)")
        log.info("Bridge version %s; published client updates: %s", __version__,
                 ", ".join(f"{k} {v['version']}" for k, v in self.public_updates().items()) or "none")
        if not self.users:
            log.warning("No users configured yet: python -m tapik_bridge.admin add <name>")
        await self.sync_listeners()
        if not self.listeners:
            log.warning("No listening ports. Set \"port\" or per-user ports in %s", self.config_path)

        loop = asyncio.get_running_loop()
        stop = loop.create_future()
        self._stop = stop
        for sig in (getattr(signal, "SIGINT", None), getattr(signal, "SIGTERM", None)):
            if sig is not None:
                try:
                    loop.add_signal_handler(sig, lambda: stop.done() or stop.set_result(None))
                except (NotImplementedError, RuntimeError):
                    pass
        self.auto_certificate = AutoCertificate(self)
        certificates = asyncio.create_task(self.auto_certificate.run())
        maintenance = asyncio.ensure_future(self._maintenance())
        updater = asyncio.ensure_future(self._self_update_loop())
        try:
            await stop
        finally:
            certificates.cancel()
            maintenance.cancel()
            updater.cancel()
            await asyncio.gather(certificates, maintenance, updater, return_exceptions=True)
            for listener in self.listeners.values():
                listener.close()
            for user in self.users.values():
                user.close_all()
            self.save_usage(force=True)
            await self.router.close()
            await self.wireguard.stop()
            await self.vpnservers.stop()
            await self.engine.stop()


def generate_cert(cert_path, key_path, common_name="localhost"):
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
    except ImportError:
        openssl = shutil.which("openssl")
        if not openssl:
            raise SystemExit(
                "No TLS certificate and neither the 'cryptography' package nor 'openssl' is available.\n"
                "Run: python -m pip install cryptography   (or set cert/key in the config)."
            )
        subprocess.run(
            [openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-keyout", key_path, "-out", cert_path, "-days", "3650", "-subj", f"/CN={common_name}",
             "-addext", f"subjectAltName=DNS:{common_name}"],
            check=True, capture_output=True,
        )
    else:
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            # the name as a SAN too: clients such as sing-box / Xray only check SANs
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(common_name)]), critical=False)
            .sign(key, hashes.SHA256())
        )
        with open(key_path, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        with open(cert_path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass


def build_ssl_context(cert_path, key_path):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_alpn_protocols(["http/1.1"])
    ctx.load_cert_chain(cert_path, key_path)
    with open(cert_path, "r", encoding="ascii") as f:
        der = ssl.PEM_cert_to_DER_cert(f.read())
    return ctx, fingerprint(der)


def main(argv=None):
    parser = argparse.ArgumentParser(description="TapikVPN bridge server")
    parser.add_argument("--config", default=DEFAULT_CONFIG, help=f"config file (default {DEFAULT_CONFIG})")
    parser.add_argument("--verbose", "-v", action="store_true", help="log every proxied connection")
    parser.add_argument("--log-file", default="", help="also write the log to this file (rotated at 1 MB)")
    parser.add_argument("--supervised", action="store_true",
                        help=f"exit with code {selfupdate.EXIT_RESTART} to be restarted (panel, bridge_server.bat)")
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    args = parser.parse_args(argv)
    fmt = "%(asctime)s %(levelname)s %(message)s"
    handlers = []
    if sys.stderr is not None:
        handlers.append(logging.StreamHandler())
    if args.log_file:
        os.makedirs(os.path.dirname(os.path.abspath(args.log_file)), exist_ok=True)
        handlers.append(logging.handlers.RotatingFileHandler(
            args.log_file, maxBytes=1 << 20, backupCount=2, encoding="utf-8"))
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO, format=fmt,
                        handlers=handlers or [logging.NullHandler()])
    if not os.path.exists(args.config):
        raise SystemExit(f"{args.config} not found. Create it with: python -m tapik_bridge.admin init")
    if selfupdate.startup_guard(selfupdate.data_dir_for(args.config)):
        log.error("Previous version restored; starting it.")
        return selfupdate.restart(raw_argv, args.supervised)
    server = BridgeServer(args.config)
    try:
        asyncio.run(server.run())
    except KeyboardInterrupt:
        server.save_usage(force=True)
    if server.restart_requested:
        log.info("Bridge restarting.")
        return selfupdate.restart(raw_argv, args.supervised)
    log.info("Bridge stopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
