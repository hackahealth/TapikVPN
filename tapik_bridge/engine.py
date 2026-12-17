"""VLESS+Reality and Hysteria2 on the Bridge through a sing-box child process (roadmap phase 12).

sing-box is only the front door: each user's traffic leaves the engine through the Bridge's internal SOCKS5
listener with a one-time token, so quotas, speed limits, expiry, accounting and the per-service way out stay
exactly where they are for the native protocol. Off by default; each protocol is turned on separately and a
failing engine never stops the rest of the Bridge.

Config (bridge_server.json):
    "engine": {"reality":   {"enabled": false, "port": 2053, "sni": "www.microsoft.com"},
               "hysteria2": {"enabled": false, "port": 0 (= the Bridge port, UDP), "obfs": false}}
Keys (Reality x25519 pair, short id, Hysteria2 obfs password) live in bridge_data/engine_state.json.
"""

import asyncio
import base64
import functools
import json
import logging
import os
import secrets
import urllib.parse

from . import binaries
from .upstream import ManagedProcess

log = logging.getLogger("tapik.engine")

ENGINE_PORT = -1                     # "port" the engine's internal SOCKS5 connections report to the inbounds
PROTOCOLS = ("reality", "hysteria2")
DEFAULTS = {"reality": {"enabled": False, "port": 2053, "sni": "www.microsoft.com"},
            "hysteria2": {"enabled": False, "port": 0, "obfs": False}}


def settings(cfg):
    """Normalised engine settings (missing keys filled, ports and names checked)."""
    raw = cfg.get("engine") or {}
    out = {}
    for proto in PROTOCOLS:
        item = dict(DEFAULTS[proto], **(raw.get(proto) or {}))
        item["enabled"] = bool(item.get("enabled"))
        port = int(item.get("port") or 0)
        if proto == "hysteria2" and not port:
            port = int(cfg.get("port", 443))
        if not 1 <= port <= 65535:
            raise ValueError(f"{proto}: invalid port {port}")
        item["port"] = port
        if proto == "reality":
            sni = str(item.get("sni") or "").strip().lower()
            if not sni or "/" in sni or ":" in sni or " " in sni:
                raise ValueError("reality: sni must be a host name such as www.microsoft.com")
            item["sni"] = sni
        out[proto] = item
    if out["reality"]["enabled"] and out["reality"]["port"] == int(cfg.get("port", 443)):
        raise ValueError("reality: the port is the Bridge's own TCP port; choose another (default 2053)")
    return out


def reality_keypair():
    """(private, public) x25519 keys, base64url without padding (sing-box / Xray format)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    key = X25519PrivateKey.generate()
    raw_priv = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                 serialization.NoEncryption())
    raw_pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    enc = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()   # noqa: E731
    return enc(raw_priv), enc(raw_pub)


def load_state(data_dir):
    try:
        with open(os.path.join(data_dir, "engine_state.json"), encoding="utf-8") as f:
            state = json.load(f)
        return state if isinstance(state, dict) else {}
    except (OSError, ValueError):
        return {}


def ensure_state(state):
    """Fill missing keys; True when something was made (then save it)."""
    changed = False
    if not state.get("reality_private") or not state.get("reality_public"):
        state["reality_private"], state["reality_public"] = reality_keypair()
        changed = True
    if not state.get("short_id"):
        state["short_id"] = secrets.token_hex(8)
        changed = True
    if not state.get("obfs_password"):
        state["obfs_password"] = secrets.token_urlsafe(16)
        changed = True
    return changed


def save_state(data_dir, state):
    os.makedirs(data_dir, exist_ok=True)
    path = os.path.join(data_dir, "engine_state.json")
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump(state, f, indent=1)
    os.replace(path + ".tmp", path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def vless_uuid(name, password, explicit=""):
    from .inbounds import user_uuid
    return str(user_uuid(name, password, explicit))


def build_config(eng, state, users, socks_port, tokens, cert=None, key=None):
    """sing-box server config. users: [(name, password, uuid_override)] of enabled users."""
    inbounds, outbounds, rules = [], [], []
    for i, (name, password, explicit) in enumerate(users):
        for proto in PROTOCOLS:
            if not eng[proto]["enabled"]:
                continue
            tag = f"{proto[0]}{i}"
            outbounds.append({"type": "socks", "tag": tag, "server": "127.0.0.1", "server_port": socks_port,
                              "username": f"{proto}/{name}", "password": tokens[name]})
            rules.append({"inbound": [f"{proto}-in"], "auth_user": [name], "outbound": tag})
    if eng["reality"]["enabled"]:
        r = eng["reality"]
        inbounds.append({
            "type": "vless", "tag": "reality-in", "listen": "::", "listen_port": r["port"],
            "users": [{"name": n, "uuid": vless_uuid(n, p, x), "flow": "xtls-rprx-vision"} for n, p, x in users],
            "tls": {"enabled": True, "server_name": r["sni"],
                    "reality": {"enabled": True, "handshake": {"server": r["sni"], "server_port": 443},
                                "private_key": state["reality_private"], "short_id": [state["short_id"]]}}})
    if eng["hysteria2"]["enabled"]:
        h = eng["hysteria2"]
        inbound = {"type": "hysteria2", "tag": "hysteria2-in", "listen": "::", "listen_port": h["port"],
                   "users": [{"name": n, "password": p} for n, p, _ in users],
                   "tls": {"enabled": True, "alpn": ["h3"], "certificate_path": cert, "key_path": key}}
        if h.get("obfs"):
            inbound["obfs"] = {"type": "salamander", "password": state["obfs_password"]}
        inbounds.append(inbound)
    rules.append({"action": "reject"})
    outbounds.append({"type": "direct", "tag": "direct"})
    return {"log": {"level": "warn", "timestamp": False}, "inbounds": inbounds, "outbounds": outbounds,
            "route": {"rules": rules}}


def firewall_rules(eng):
    """(protocol, port, label) to open in the system firewall for the enabled engine protocols."""
    rules = []
    if eng["reality"]["enabled"]:
        rules.append(("tcp", eng["reality"]["port"], "Reality"))
    if eng["hysteria2"]["enabled"]:
        rules.append(("udp", eng["hysteria2"]["port"], "Hysteria2"))
    return rules


def user_links(cfg, entry, host, state, cert_pinned=False):
    """vless+reality:// and hysteria2:// links of one user (only for protocols that are on)."""
    try:
        eng = settings(cfg)
    except ValueError:
        return {}
    name, password = str(entry.get("name", "")), str(entry.get("password", ""))
    server_host = f"[{host}]" if ":" in host else host
    tag = urllib.parse.quote(f"Tapik-{name}")
    links = {}
    if eng["reality"]["enabled"] and state.get("reality_public"):
        q = {"encryption": "none", "flow": "xtls-rprx-vision", "security": "reality", "sni": eng["reality"]["sni"],
             "fp": "chrome", "pbk": state["reality_public"], "sid": state.get("short_id", ""), "type": "tcp"}
        uid = vless_uuid(name, password, entry.get("uuid", ""))
        links["reality"] = f"vless://{uid}@{server_host}:{eng['reality']['port']}?{urllib.parse.urlencode(q)}#{tag}-Reality"
    if eng["hysteria2"]["enabled"]:
        q = {"sni": cfg.get("cert_name") or host}
        if not cert_pinned:
            q["insecure"] = "1"
        if eng["hysteria2"].get("obfs"):
            q["obfs"] = "salamander"
            q["obfs-password"] = state.get("obfs_password", "")
        links["hysteria2"] = (f"hysteria2://{urllib.parse.quote(password, safe='')}@{server_host}:"
                              f"{eng['hysteria2']['port']}?{urllib.parse.urlencode(q)}#{tag}-Hysteria2")
    return links


class Engine:
    """Runs and supervises the sing-box engine for the Bridge server."""

    def __init__(self, server):
        self.server = server
        self.process = None
        self.config = None
        self.listener = None
        self.socks_port = 0
        self.tokens = {}
        self.state = {}
        self.settings = None
        self.error = ""
        self.cert_pinned = False
        self.firewall = []

    def check_token(self, name, token):
        expected = self.tokens.get(name)
        return bool(expected) and secrets.compare_digest(expected, token)

    def _cert(self, cfg, data_dir):
        cert, key = cfg.get("cert"), cfg.get("key")
        if cert and key and os.path.exists(cert) and os.path.exists(key):
            self.cert_pinned = bool(cfg.get("cert_name"))
            return os.path.abspath(cert), os.path.abspath(key)
        cert, key = os.path.join(data_dir, "engine_cert.pem"), os.path.join(data_dir, "engine_key.pem")
        if not (os.path.exists(cert) and os.path.exists(key)):
            from .server import generate_cert
            generate_cert(cert, key, "tapik.bridge")
        self.cert_pinned = False
        return cert, key

    async def configure(self, cfg, app_dir, data_dir):
        try:
            eng = settings(cfg)
        except ValueError as error:
            self.error = str(error)
            log.error("Engine: %s", error)
            await self.stop()
            return
        self.settings = eng
        if not any(eng[p]["enabled"] for p in PROTOCOLS):
            await self.stop()
            return
        if self.listener is None:
            self.listener = await asyncio.start_server(functools.partial(self._handle), "127.0.0.1", 0)
            self.socks_port = self.listener.sockets[0].getsockname()[1]
        loop = asyncio.get_running_loop()
        singbox = await loop.run_in_executor(None, binaries.ensure_singbox, app_dir, cfg.get("singbox_path", ""))
        if not singbox:
            self.error = "sing-box is not available (see the log)"
            log.error("Engine: %s", self.error)
            return
        state = load_state(data_dir)
        try:
            if ensure_state(state):
                save_state(data_dir, state)
            cert, key = self._cert(cfg, data_dir)
        except (ImportError, OSError, SystemExit) as error:
            self.error = f"cannot make keys/certificate: {error}"
            log.error("Engine: %s", self.error)
            return
        self.state = state
        users = []
        for name in sorted(self.server.users):
            user = self.server.users[name]
            if not user.enabled:
                continue
            entry = next((u for u in cfg.get("users", []) if u.get("name") == name), {})
            users.append((name, str(entry.get("password", "")), entry.get("uuid", "")))
            self.tokens.setdefault(name, secrets.token_hex(16))
        for name in list(self.tokens):
            if name not in self.server.users:
                del self.tokens[name]
        config = build_config(eng, state, users, self.socks_port, self.tokens, cert, key)
        if config == self.config and self.process is not None:
            return
        path = os.path.join(data_dir, "engine-singbox.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(config, f, indent=1)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        if self.process is not None:
            await self.process.stop()
        rules = firewall_rules(eng)
        if rules != self.firewall:
            from . import vpnserver
            await loop.run_in_executor(None, vpnserver.close_firewall, [r for r in self.firewall if r not in rules])
            for note in await loop.run_in_executor(None, vpnserver.open_firewall, rules):
                log.warning("Engine: %s", note)
            self.firewall = rules
        self.process = ManagedProcess("engine", [singbox, "run", "-c", path], data_dir)
        self.process.start()
        self.config = config
        self.error = ""
        on = [f"{p} {'TCP' if p == 'reality' else 'UDP'} {eng[p]['port']}" for p in PROTOCOLS if eng[p]["enabled"]]
        log.info("Engine: %s (%d user(s))", ", ".join(on), len(users))

    async def _handle(self, reader, writer):
        """Connections of Reality/Hysteria2 users, from the sing-box engine on 127.0.0.1."""
        from .protocol import BridgeError
        try:
            first = await asyncio.wait_for(reader.read(4096), 20)
            if first and first[0] == 5:
                await self.server.inbounds.socks_conn(reader, writer, first, "engine", ENGINE_PORT, "engine")
        except (BridgeError, asyncio.IncompleteReadError, asyncio.TimeoutError, OSError, ValueError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def stop(self):
        if self.process is not None:
            await self.process.stop()
            self.process = None
            self.config = None
            log.info("Engine: stopped")
        if self.firewall:
            from . import vpnserver
            await asyncio.get_running_loop().run_in_executor(None, vpnserver.close_firewall, self.firewall)
            self.firewall = []
        if self.listener is not None:
            self.listener.close()
            self.listener = None

    def links(self, cfg, entry, host):
        if self.process is None:
            return {}
        return user_links(cfg, entry, host, self.state, self.cert_pinned)

    def status(self):
        if not self.settings or not any(self.settings[p]["enabled"] for p in PROTOCOLS):
            return {"enabled": False, "error": self.error}
        return {"enabled": True, "error": self.error,
                "protocols": {p: self.settings[p]["port"] for p in PROTOCOLS if self.settings[p]["enabled"]},
                "running": bool(self.process and self.process.process and self.process.process.returncode is None),
                "last": self.process.last_line if self.process else ""}
