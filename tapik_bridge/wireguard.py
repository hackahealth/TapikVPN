"""WireGuard inbound of the bridge.

A private sing-box process runs a userspace WireGuard server (one peer per user, no TUN, no change
to the server's network). Every peer's traffic is handed to the bridge through an internal SOCKS5
port on 127.0.0.1 with that user's one-time token, so quotas, speed limits, devices, upstream VPNs
and per-service routing work exactly as for the other protocols.

Config (bridge_server.json):
    "wireguard": {"enabled": true, "port": 51820, "subnet": "10.77.0.0/16", "mtu": 1280, "keepalive": 25,
                  "dns": "1.1.1.1", "endpoint": "<public address for exported .conf files>"}
MTU 1280 (the IPv6 minimum) survives the small path MTU of many Iranian mobile and PPPoE links;
keepalive 25 s keeps NAT/filter state alive. A config saved before 0.10 without "mtu" keeps 1408 until
"Apply safe defaults" (safe_defaults) is used.
Keys and addresses: bridge_data/wireguard.json (kept between restarts).
"""

import asyncio
import base64
import functools
import ipaddress
import json
import logging
import os
import secrets
import subprocess
import sys

from . import binaries
from .upstream import ManagedProcess

log = logging.getLogger("tapik-bridge")

DEFAULT_PORT = 51820
DEFAULT_SUBNET = "10.77.0.0/16"
DEFAULT_MTU = 1280            # new installs (roadmap phase 5)
LEGACY_MTU = 1408             # what a config written before 0.10 without "mtu" used
DEFAULT_KEEPALIVE = 25
SAFE_DEFAULTS = {"mtu": DEFAULT_MTU, "keepalive": DEFAULT_KEEPALIVE}
DEFAULT_DNS = "1.1.1.1"
INTERNAL_PORT = 0          # "port" the internal SOCKS listener reports to the inbounds (no port limits)


def generate_keypair(singbox=None):
    """(private, public) WireGuard keys, base64."""
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    except ImportError:
        if not singbox:
            raise RuntimeError("cannot make WireGuard keys: install the 'cryptography' package")
        kwargs = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)} if sys.platform == "win32" else {}
        out = subprocess.run([singbox, "generate", "wg-keypair"], capture_output=True, text=True, check=True,
                             **kwargs).stdout
        values = dict(line.split(":", 1) for line in out.splitlines() if ":" in line)
        return values["PrivateKey"].strip(), values["PublicKey"].strip()
    key = X25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(private).decode(), base64.b64encode(public).decode()


def settings(cfg):
    wg = cfg.get("wireguard") or {}
    try:
        subnet = ipaddress.ip_network(str(wg.get("subnet") or DEFAULT_SUBNET), strict=False)
    except ValueError:
        subnet = ipaddress.ip_network(DEFAULT_SUBNET)
    if subnet.version != 4 or subnet.num_addresses < 4:
        subnet = ipaddress.ip_network(DEFAULT_SUBNET)
    try:
        mtu = int(wg.get("mtu") or (LEGACY_MTU if wg else DEFAULT_MTU))
    except (TypeError, ValueError):
        mtu = DEFAULT_MTU
    try:
        keepalive = int(wg["keepalive"]) if wg.get("keepalive") is not None else DEFAULT_KEEPALIVE
    except (TypeError, ValueError):
        keepalive = DEFAULT_KEEPALIVE
    return {"enabled": bool(wg.get("enabled", False)), "port": int(wg.get("port") or DEFAULT_PORT),
            "subnet": subnet, "mtu": min(1500, max(1280, mtu)), "keepalive": min(600, max(0, keepalive)),
            "dns": str(wg.get("dns") or DEFAULT_DNS), "endpoint": str(wg.get("endpoint") or "").strip()}


def safe_defaults(cfg):
    """Explicit opt-in for an existing install: MTU 1280 and keepalive 25 (other settings unchanged).
    Returns the list of changed keys."""
    wg = cfg.setdefault("wireguard", {})
    changed = [k for k, v in SAFE_DEFAULTS.items() if wg.get(k) != v]
    wg.update(SAFE_DEFAULTS)
    return changed


def load_state(data_dir):
    path = os.path.join(data_dir, "wireguard.json")
    try:
        with open(path, "r", encoding="utf-8") as f:
            state = json.load(f)
    except (OSError, ValueError):
        state = {}
    state.setdefault("server", {})
    state.setdefault("peers", {})
    return state


def save_state(data_dir, state):
    path = os.path.join(data_dir, "wireguard.json")
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=1)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def ensure_peers(state, names, subnet, singbox=None):
    """Stable keys for existing accounts; remove deleted accounts' stale keys."""
    names=set(names)
    changed = False
    for removed in set(state['peers']) - names:
        del state['peers'][removed]
        changed=True
    if not state["server"].get("private_key"):
        private, public = generate_keypair(singbox)
        state["server"] = {"private_key": private, "public_key": public}
        changed = True
    hosts = subnet.hosts()
    server_ip = str(next(hosts))
    if state["server"].get("address") != server_ip or state.get("subnet") != str(subnet):
        state["server"]["address"] = server_ip
        if state.get("subnet") != str(subnet):
            for peer in state["peers"].values():
                peer.pop("address", None)
        state["subnet"] = str(subnet)
        changed = True
    used = {p.get("address") for p in state["peers"].values() if p.get("address")}
    for name in sorted(names):
        peer = state["peers"].get(name)
        if peer is None:
            private, public = generate_keypair(singbox)
            peer = state["peers"][name] = {"private_key": private, "public_key": public}
            changed = True
        if not peer.get("address"):
            for ip in hosts:
                if str(ip) not in used and str(ip) != server_ip:
                    peer["address"] = str(ip)
                    used.add(str(ip))
                    changed = True
                    break
            else:
                log.error("WireGuard: no free address in %s for %s", subnet, name)
    return changed


def client_conf(info, endpoint_host, name=""):
    """A standard WireGuard .conf (works in the official WireGuard apps)."""
    host = endpoint_host or "YOUR-SERVER-ADDRESS"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    lines = [f"# TapikVPN bridge, user {name}" if name else "# TapikVPN bridge", "[Interface]",
             f"PrivateKey = {info['private_key']}", f"Address = {info['address']}/32",
             f"DNS = {info['dns']}", f"MTU = {info['mtu']}", "", "[Peer]",
             f"PublicKey = {info['public_key']}", "AllowedIPs = 0.0.0.0/0, ::/0",
             f"Endpoint = {host}:{info['port']}"]
    keepalive = int(info.get("keepalive", DEFAULT_KEEPALIVE) or 0)
    if keepalive:
        lines.append(f"PersistentKeepalive = {keepalive}")
    lines.append("")
    return "\n".join(lines)


class WireGuardInbound:
    def __init__(self, server):
        self.server = server
        self.process = None
        self.config = None
        self.listener = None
        self.socks_port = 0
        self.tokens = {}           # user name -> secret for the internal SOCKS5 port
        self.state = None
        self.settings = None
        self.error = ""

    def check_token(self, name, token):
        expected = self.tokens.get(name)
        return bool(expected) and secrets.compare_digest(expected, token)

    async def configure(self, cfg, app_dir, data_dir):
        wg = settings(cfg)
        self.settings = wg
        if not wg["enabled"]:
            await self.stop()
            return
        if self.listener is None:
            self.listener = await asyncio.start_server(
                functools.partial(self.server._handle_internal_socks), "127.0.0.1", 0)
            self.socks_port = self.listener.sockets[0].getsockname()[1]
        loop = asyncio.get_running_loop()
        singbox = await loop.run_in_executor(None, binaries.ensure_singbox, app_dir, cfg.get("singbox_path", ""))
        if not singbox:
            self.error = "sing-box is not available (see the log)"
            log.error("WireGuard: %s", self.error)
            return
        names = sorted(self.server.users)
        state = load_state(data_dir)
        try:
            if ensure_peers(state, names, wg["subnet"], singbox):
                save_state(data_dir, state)
        except (RuntimeError, OSError, subprocess.CalledProcessError, KeyError) as error:
            self.error = f"cannot make keys: {error}"
            log.error("WireGuard: %s", self.error)
            return
        self.state = state
        for name in names:
            self.tokens.setdefault(name, secrets.token_hex(16))
        for name in list(self.tokens):
            if name not in self.server.users:
                del self.tokens[name]
        prefix = wg["subnet"].prefixlen
        peers, outbounds, rules = [], [], []
        for i, name in enumerate(names):
            peer = state["peers"].get(name) or {}
            user = self.server.users[name]
            if not peer.get("address") or not user.enabled:
                continue
            peers.append({"public_key": peer["public_key"], "allowed_ips": [peer["address"] + "/32"]})
            tag = f"u{i}"
            outbounds.append({"type": "socks", "tag": tag, "server": "127.0.0.1", "server_port": self.socks_port,
                              "username": name, "password": self.tokens[name]})
            rules.append({"source_ip_cidr": [peer["address"] + "/32"], "outbound": tag})
        rules.append({"action": "reject"})
        outbounds.append({"type": "direct", "tag": "direct"})
        config = {"log": {"level": "warn", "timestamp": False},
                  "endpoints": [{"type": "wireguard", "tag": "wg-in", "system": False, "mtu": wg["mtu"],
                                 "address": [f"{state['server']['address']}/{prefix}"],
                                 "private_key": state["server"]["private_key"], "listen_port": wg["port"],
                                 "peers": peers}],
                  "outbounds": outbounds, "route": {"rules": rules}}
        if config == self.config and self.process is not None:
            return
        path = os.path.join(data_dir, "wireguard-singbox.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(config, f, indent=1)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        if self.process is not None:
            await self.process.stop()
        self.process = ManagedProcess("wireguard", [singbox, "run", "-c", path], data_dir)
        self.process.start()
        self.config = config
        self.error = ""
        log.info("WireGuard: listening on UDP port %d (%d peer(s), subnet %s)", wg["port"], len(peers), wg["subnet"])

    async def stop(self):
        if self.process is not None:
            await self.process.stop()
            self.process = None
            self.config = None
            log.info("WireGuard: stopped")
        if self.listener is not None:
            self.listener.close()
            self.listener = None

    @property
    def running(self):
        return bool(self.process and self.process.process and self.process.process.returncode is None)

    def _ready_peer(self,name):
        user=self.server.users.get(name)
        if (not self.running or not self.state or not self.config or not self.settings
                or not self.settings.get("enabled") or user is None or user.block_status() is not None
                or getattr(user,"require_named_egress",False)):
            return None
        peer=self.state["peers"].get(name)
        if not peer or not all(peer.get(k) for k in ("address","public_key","private_key")):
            return None
        # Require this approved peer in the running helper's own configuration,
        # not just a key persisted while a replacement helper is starting.
        endpoints=self.config.get("endpoints",[])
        if not any(p.get("public_key")==peer["public_key"] and peer["address"]+"/32" in p.get("allowed_ips",[])
                   for e in endpoints for p in e.get("peers",[])):
            return None
        return peer

    def client_info(self, name):
        """Credential provisioning only to a current eligible peer in a running helper."""
        peer=self._ready_peer(name)
        if peer is None:
            return None
        wg = self.settings
        return {"port": wg["port"], "public_key": self.state["server"]["public_key"],
                "private_key": peer["private_key"], "address": peer["address"], "dns": wg["dns"], "mtu": wg["mtu"],
                "keepalive": wg["keepalive"]}

    def status(self):
        if not self.settings or not self.settings["enabled"]:
            return {"enabled": False}
        return {"enabled": True, "port": self.settings["port"], "error": self.error,
                "running":self.running,
                "ready_peers":sorted(name for name in self.server.users if self._ready_peer(name) is not None),
                "last": self.process.last_line if self.process else ""}
