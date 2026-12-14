"""Classic VPN servers (OpenVPN, SSTP, L2TP, PPTP) that the bridge starts on demand.

The bridge stays a bridge: every server below is off by default and costs nothing. Turning one on makes the
bridge also act as that VPN server for the same users and passwords; turning it off stops the helper again.

    "vpn_servers": {
        "endpoint": "<public address written into client files>",
        "dns": "1.1.1.1",
        "openvpn": {"enabled": true, "port": 1194, "proto": "udp", "subnet": "10.78.0.0/24", "tls_crypt": true},
        "sstp":    {"enabled": true, "port": 8443},
        "l2tp":    {"enabled": true, "port": 1701, "psk": "..."},
        "pptp":    {"enabled": true},
        "ppp_subnet": "10.79.0.0/24"
    }

OpenVPN runs as its own `openvpn` process (private CA made here, tls-crypt key, logins checked against the bridge's
users). SSTP, L2TP and PPTP are served by one `accel-pppd` process (accel-ppp) with a chap-secrets file made from the
bridge's users. L2TP over IPsec needs strongSwan next to it: `ipsec_conf()` writes the matching files.
Linux with root only. Traffic of these users is routed and NATed by the kernel, so the bridge's per-user quotas,
speed limits and per-service routing do not apply to it; users that are disabled, expired or over quota are removed
from the login files at the next refresh.

Files: bridge_data/vpnserver/
"""

import asyncio
import datetime
import hashlib
import ipaddress
import json
import logging
import os
import secrets
import shutil
import subprocess
import sys

from .upstream import ManagedProcess

log = logging.getLogger("tapik-bridge")

PROTOCOLS = ("openvpn", "sstp", "l2tp", "pptp")
DEFAULTS = {
    "openvpn": {"port": 1194, "proto": "udp", "subnet": "10.78.0.0/24", "tls_crypt": True},
    "sstp": {"port": 8443},
    "l2tp": {"port": 1701, "psk": ""},
    "pptp": {},
}
DEFAULT_PPP_SUBNET = "10.79.0.0/24"
DEFAULT_DNS = "1.1.1.1"


def settings(cfg):
    """Normalized `vpn_servers` section."""
    raw = cfg.get("vpn_servers") or {}
    result = {"endpoint": str(raw.get("endpoint") or "").strip(), "dns": str(raw.get("dns") or DEFAULT_DNS),
              "ppp_subnet": str(raw.get("ppp_subnet") or DEFAULT_PPP_SUBNET)}
    for name in PROTOCOLS:
        entry = dict(DEFAULTS[name])
        entry.update({k: v for k, v in (raw.get(name) or {}).items() if v not in (None, "")})
        entry["enabled"] = bool((raw.get(name) or {}).get("enabled", False))
        result[name] = entry
    for target, field, default in ((result, "ppp_subnet", DEFAULT_PPP_SUBNET),
                                   (result["openvpn"], "subnet", DEFAULTS["openvpn"]["subnet"])):
        try:
            net = ipaddress.ip_network(str(target[field]), strict=False)
            if net.version != 4 or net.num_addresses < 8:
                raise ValueError
            target[field] = str(net)
        except ValueError:
            target[field] = default
    return result


def any_enabled(cfg):
    s = settings(cfg)
    return any(s[name]["enabled"] for name in PROTOCOLS)


# ------------------------------------------------------------------ files
def _write(path, text, mode=0o600):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    try:
        os.chmod(tmp, mode)
    except OSError:
        pass
    os.replace(tmp, path)


def ensure_pki(directory, common_name="tapik-vpn"):
    """CA, server certificate and tls-crypt key in `directory` (kept between runs). Returns the paths."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    os.makedirs(directory, exist_ok=True)
    paths = {name: os.path.join(directory, name) for name in
             ("ca.crt", "ca.key", "server.crt", "server.key", "tls-crypt.key")}
    if not all(os.path.isfile(paths[n]) for n in ("ca.crt", "ca.key", "server.crt", "server.key")):
        now = datetime.datetime.now(datetime.timezone.utc)

        def name(cn):
            return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

        ca_key = ec.generate_private_key(ec.SECP384R1())
        ca = (x509.CertificateBuilder().subject_name(name(common_name + " CA")).issuer_name(name(common_name + " CA"))
              .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=3650))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
              .sign(ca_key, hashes.SHA384()))
        key = ec.generate_private_key(ec.SECP384R1())
        cert = (x509.CertificateBuilder().subject_name(name(common_name)).issuer_name(ca.subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=3650))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .sign(ca_key, hashes.SHA384()))
        pem = serialization.Encoding.PEM

        def key_pem(k):
            return k.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()

        _write(paths["ca.crt"], ca.public_bytes(pem).decode(), 0o644)
        _write(paths["ca.key"], key_pem(ca_key))
        _write(paths["server.crt"], cert.public_bytes(pem).decode(), 0o644)
        _write(paths["server.key"], key_pem(key))
    if not os.path.isfile(paths["tls-crypt.key"]):
        lines = [secrets.token_hex(16) for _ in range(16)]
        _write(paths["tls-crypt.key"], "#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\n"
               + "\n".join(lines) + "\n-----END OpenVPN Static key V1-----\n")
    return paths


def hash_password(password, salt):
    """scrypt (the login script must use the same parameters)."""
    return hashlib.scrypt(password.encode("utf-8"), salt=salt.encode("utf-8"), n=2 ** 14, r=8, p=1,
                          dklen=32).hex()


AUTH_SCRIPT = '''#!/usr/bin/env python3
import hashlib, hmac, json, os, sys
try:
    with open(%(users)r, "r", encoding="utf-8") as f:
        users = json.load(f)
    entry = users.get(os.environ.get("username", ""))
    ok = bool(entry) and hmac.compare_digest(hashlib.scrypt(os.environ.get("password", "").encode(), salt=entry["salt"].encode(),
                                                          n=2 ** 14, r=8, p=1, dklen=32).hex(), entry["hash"])
except Exception:
    ok = False
sys.exit(0 if ok else 1)
'''


def openvpn_server_conf(s, directory, tun_name="tapik-ovpn"):
    o = s["openvpn"]
    net = ipaddress.ip_network(o["subnet"])
    p = lambda n: os.path.join(directory, n)  # noqa: E731
    lines = [
        f"port {o['port']}", f"proto {o['proto']}", f"dev {tun_name}", "dev-type tun", "topology subnet",
        f"server {net.network_address} {net.netmask}", "keepalive 10 60", "persist-key", "persist-tun",
        f"ca {p('ca.crt')}", f"cert {p('server.crt')}", f"key {p('server.key')}", "dh none", "ecdh-curve secp384r1",
        "tls-version-min 1.2", "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC",
        "data-ciphers-fallback AES-256-CBC", "auth SHA256",
        "verify-client-cert none", "username-as-common-name", "script-security 2",
        f"auth-user-pass-verify {p('auth.py')} via-env",
        'push "redirect-gateway def1 bypass-dhcp"', f'push "dhcp-option DNS {s["dns"]}"',
        f"status {p('openvpn-status.log')} 30", "verb 3",
    ]
    if o.get("tls_crypt"):
        lines.append(f"tls-crypt {p('tls-crypt.key')}")
    if o["proto"] == "udp":
        lines.append("explicit-exit-notify 1")
    return "\n".join(line for line in lines if line) + "\n"


def openvpn_client_conf(s, directory, host, name=""):
    """A client .ovpn (user name and password are asked by the app)."""
    o = s["openvpn"]
    with open(os.path.join(directory, "ca.crt"), "r", encoding="utf-8") as f:
        ca = f.read().strip()
    host = host or s["endpoint"] or "YOUR-SERVER-ADDRESS"
    lines = [f"# TapikVPN bridge, user {name}" if name else "# TapikVPN bridge", "client", "dev tun",
             f"proto {o['proto']}", f"remote {host} {o['port']}", "nobind", "persist-key", "persist-tun",
             "auth-user-pass", "remote-cert-tls server", "auth SHA256", "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC",
             "data-ciphers-fallback AES-256-CBC", "verb 3", "<ca>", ca, "</ca>"]
    if o.get("tls_crypt"):
        with open(os.path.join(directory, "tls-crypt.key"), "r", encoding="utf-8") as f:
            lines += ["<tls-crypt>", f.read().strip(), "</tls-crypt>"]
    return "\n".join(lines) + "\n"


def chap_secrets(users):
    """accel-ppp chap-secrets: `name * password *` (names and passwords with spaces are quoted)."""
    def q(text):
        return '"' + text.replace('"', "") + '"' if (" " in text or "\t" in text) else text
    return "".join(f"{q(n)} * {q(p)} *\n" for n, p in sorted(users.items())) or "# no users\n"


def accel_conf(s, directory):
    """accel-pppd configuration for the enabled one(s) of SSTP, L2TP and PPTP."""
    net = ipaddress.ip_network(s["ppp_subnet"])
    hosts = net.hosts()
    gateway = str(next(hosts))
    p = lambda n: os.path.join(directory, n)  # noqa: E731
    modules = ["log_file", "auth_mschap_v2", "auth_mschap_v1", "auth_chap_md5", "auth_pap", "chap-secrets", "ippool"]
    sections = []
    if s["sstp"]["enabled"]:
        modules.append("sstp")
        sections.append(f"[sstp]\nbind=0.0.0.0\nport={s['sstp']['port']}\naccept=ssl\n"
                        f"ssl-pemfile={p('server.crt')}\nssl-keyfile={p('server.key')}\nverbose=1\n")
    if s["l2tp"]["enabled"]:
        modules.append("l2tp")
        sections.append(f"[l2tp]\nbind=0.0.0.0\nport={s['l2tp']['port']}\nverbose=1\n")
    if s["pptp"]["enabled"]:
        modules.append("pptp")
        sections.append("[pptp]\nverbose=1\n")
    return (
        "[modules]\n" + "\n".join(modules) + "\n\n"
        "[core]\nlog-error=" + p("accel-core.log") + "\nthread-count=2\n\n"
        "[common]\n\n"
        "[ppp]\nverbose=1\nmin-mtu=1280\nmtu=1400\nmru=1400\nipv4=require\nipv6=deny\n\n"
        "[auth]\nany-login=0\nnoauth=0\n\n"
        f"[chap-secrets]\nchap-secrets={p('chap-secrets')}\n\n"
        f"[ip-pool]\ngw-ip-address={gateway}\n{net}\n\n"
        f"[dns]\ndns1={s['dns']}\n\n"
        "[log]\nlog-file=" + p("accel-ppp.log") + "\nlog-emerg=" + p("accel-emerg.log") + "\nlevel=3\n\n"
        + "\n".join(sections))


def ipsec_conf(s):
    """strongSwan files (ipsec.conf, ipsec.secrets) for L2TP over IPsec with a pre-shared key."""
    psk = s["l2tp"].get("psk") or ""
    conf = ("conn tapik-l2tp\n    keyexchange=ikev1\n    authby=secret\n    type=transport\n    left=%any\n"
            "    leftprotoport=17/1701\n    right=%any\n    rightprotoport=17/%any\n    auto=add\n"
            "    ike=aes256-sha1-modp2048,aes128-sha1-modp1024,3des-sha1-modp1024!\n"
            "    esp=aes256-sha1,aes128-sha1,3des-sha1!\n")
    return conf, f': PSK "{psk}"\n'


# ------------------------------------------------------------------ the running service
def _find(*names):
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return None


def _run(argv):
    return subprocess.run(argv, capture_output=True, text=True)


class VpnServers:
    def __init__(self, server):
        self.server = server
        self.openvpn = None
        self.accel = None
        self.settings = None
        self.errors = {}
        self._nat = set()
        self._logins_sig = None

    def _users(self):
        users = {}
        for name, user in self.server.users.items():
            if user.enabled and user.password and user.block_status() is None:
                users[name] = user.password
        return users

    async def configure(self, cfg, data_dir):
        s = self.settings = settings(cfg)
        wanted = {n for n in PROTOCOLS if s[n]["enabled"]}
        self.errors = {}
        if not wanted:
            await self.stop()
            return
        if not sys.platform.startswith("linux") or (hasattr(os, "geteuid") and os.geteuid() != 0):
            for name in wanted:
                self.errors[name] = "VPN servers need Linux and root (or CAP_NET_ADMIN)"
            log.error("VPN servers: %s", self.errors[next(iter(wanted))])
            await self.stop()
            return
        directory = os.path.join(data_dir, "vpnserver")
        os.makedirs(directory, exist_ok=True)
        loop = asyncio.get_running_loop()
        try:
            await loop.run_in_executor(None, ensure_pki, directory)
        except Exception as error:  # noqa: BLE001
            for name in wanted:
                self.errors[name] = f"cannot make certificates: {error}"
            log.error("VPN servers: %s", error)
            return
        users = self._users()
        await self._openvpn(s, directory, data_dir, users, "openvpn" in wanted)
        await self._accel(s, directory, data_dir, users, wanted & {"sstp", "l2tp", "pptp"})
        if wanted & {"sstp", "l2tp", "pptp", "openvpn"}:
            await loop.run_in_executor(None, self._enable_forwarding, s, wanted)

    async def _openvpn(self, s, directory, data_dir, users, on):
        if not on:
            if self.openvpn:
                await self.openvpn.stop()
                self.openvpn = None
            return
        binary = _find("openvpn")
        if not binary:
            self.errors["openvpn"] = "the 'openvpn' program is not installed (apt install openvpn)"
            log.error("VPN servers: %s", self.errors["openvpn"])
            return
        self._write_logins(directory, openvpn=True, force=True)
        _write(os.path.join(directory, "auth.py"), AUTH_SCRIPT % {"users": os.path.join(directory, "users.json")}, 0o700)
        conf = openvpn_server_conf(s, directory)
        path = os.path.join(directory, "openvpn.conf")
        changed = not os.path.isfile(path) or open(path, "r", encoding="utf-8").read() != conf
        _write(path, conf)
        if self.openvpn is None or changed:
            if self.openvpn:
                await self.openvpn.stop()
            self.openvpn = ManagedProcess("openvpn-server", [binary, "--config", path], directory)
            self.openvpn.start()
            log.info("VPN servers: OpenVPN listening on %s/%d", s["openvpn"]["proto"], s["openvpn"]["port"])

    async def _accel(self, s, directory, data_dir, users, wanted):
        if not wanted:
            if self.accel:
                await self.accel.stop()
                self.accel = None
            return
        binary = _find("accel-pppd")
        if not binary:
            for name in wanted:
                self.errors[name] = "the 'accel-pppd' program (accel-ppp) is not installed"
            log.error("VPN servers: accel-pppd is not installed")
            return
        self._write_logins(directory, accel=True, force=True)
        conf = accel_conf(s, directory)
        path = os.path.join(directory, "accel-ppp.conf")
        changed = not os.path.isfile(path) or open(path, "r", encoding="utf-8").read() != conf
        _write(path, conf)
        if "l2tp" in wanted:
            ipsec, secrets_text = ipsec_conf(s)
            _write(os.path.join(directory, "ipsec.conf"), ipsec, 0o644)
            _write(os.path.join(directory, "ipsec.secrets"), secrets_text)
        if self.accel is None or changed:
            if self.accel:
                await self.accel.stop()
            self.accel = ManagedProcess("accel-ppp", [binary, "-c", path], directory)
            self.accel.start()
            log.info("VPN servers: accel-ppp serving %s", ", ".join(sorted(wanted)))
        # accel-ppp re-reads chap-secrets by itself; no restart is needed when only users changed.

    def _enable_forwarding(self, s, wanted):
        """IP forwarding and NAT for the VPN subnets (iptables). Failures are logged, never fatal."""
        try:
            with open("/proc/sys/net/ipv4/ip_forward", "w") as f:
                f.write("1")
        except OSError as error:
            log.warning("VPN servers: cannot turn on IP forwarding: %s", error)
        iptables = _find("iptables")
        if not iptables:
            log.warning("VPN servers: iptables not found; add NAT for %s yourself", s["ppp_subnet"])
            return
        subnets = []
        if "openvpn" in wanted:
            subnets.append(s["openvpn"]["subnet"])
        if wanted & {"sstp", "l2tp", "pptp"}:
            subnets.append(s["ppp_subnet"])
        for subnet in subnets:
            if _run([iptables, "-t", "nat", "-C", "POSTROUTING", "-s", subnet, "-j", "MASQUERADE"]).returncode != 0:
                result = _run([iptables, "-t", "nat", "-A", "POSTROUTING", "-s", subnet, "-j", "MASQUERADE"])
                if result.returncode != 0:
                    log.warning("VPN servers: NAT rule for %s failed: %s", subnet, result.stderr.strip())
                    continue
            self._nat.add(subnet)

    def _write_logins(self, directory, openvpn=None, accel=None, force=False):
        """Login files for the running servers; only rewritten when the users or passwords changed."""
        openvpn = bool(self.openvpn) if openvpn is None else openvpn
        accel = bool(self.accel) if accel is None else accel
        users = self._users()
        signature = json.dumps([sorted(users.items()), openvpn, accel])
        if signature == self._logins_sig and not force:
            return
        self._logins_sig = signature
        if openvpn:
            salt = secrets.token_hex(8)
            _write(os.path.join(directory, "users.json"), json.dumps(
                {n: {"salt": salt, "hash": hash_password(p, salt)} for n, p in users.items()}))
        if accel:
            _write(os.path.join(directory, "chap-secrets"), chap_secrets(users))

    async def refresh_users(self, data_dir):
        """Rewrite the login files after the users changed (called with the usual maintenance)."""
        if self.settings and (self.openvpn or self.accel):
            self._write_logins(os.path.join(data_dir, "vpnserver"))

    async def stop(self):
        for attr in ("openvpn", "accel"):
            proc = getattr(self, attr)
            if proc is not None:
                await proc.stop()
                setattr(self, attr, None)
                log.info("VPN servers: %s stopped", attr)
        iptables = _find("iptables")
        for subnet in list(self._nat):
            if iptables:
                _run([iptables, "-t", "nat", "-D", "POSTROUTING", "-s", subnet, "-j", "MASQUERADE"])
            self._nat.discard(subnet)

    def status(self):
        s = self.settings
        if not s or not any(s[n]["enabled"] for n in PROTOCOLS):
            return {"enabled": False}
        running = {"openvpn": bool(self.openvpn)}
        for name in ("sstp", "l2tp", "pptp"):
            running[name] = bool(self.accel) and s[name]["enabled"]
        return {"enabled": True, "servers": {n: {"enabled": s[n]["enabled"], "running": running[n] and n not in self.errors,
                                                "port": s[n].get("port"), "error": self.errors.get(n, "")}
                                             for n in PROTOCOLS}}


# ------------------------------------------------------------------ MikroTik (RouterOS 7) scripts
def _q(text):
    return '"' + str(text).replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$") + '"'


def mikrotik_script(kind, s, name, password, host, lan="192.168.88.0/24", wg_info=None, tag="tapik"):
    """RouterOS commands that make a MikroTik a client of this bridge. `kind`: wireguard, sstp, l2tp, pptp, ovpn.

    The router's own LAN `lan` is sent through the bridge by a routing table; everything else keeps its normal way.
    """
    host = host or s["endpoint"] or "YOUR-SERVER-ADDRESS"
    iface = f"{tag}-{kind}"
    out = [f"# TapikVPN bridge -> MikroTik (RouterOS 7), user {name}, type {kind}",
           f"# Only traffic from {lan} goes through the bridge. Paste into the router's terminal."]
    if kind == "wireguard":
        if not wg_info:
            raise ValueError("WireGuard is off or has no keys for this user yet")
        out += [f"/interface wireguard add name={iface} private-key={_q(wg_info['private_key'])} mtu={wg_info['mtu']}",
                f"/interface wireguard peers add interface={iface} public-key={_q(wg_info['public_key'])} "
                f"endpoint-address={host} endpoint-port={wg_info['port']} allowed-address=0.0.0.0/0 "
                "persistent-keepalive=25s",
                f"/ip address add address={wg_info['address']}/32 interface={iface}"]
    elif kind == "sstp":
        o = s["sstp"]
        out += [f"/interface sstp-client add name={iface} connect-to={host} port={o['port']} user={_q(name)} "
                f"password={_q(password)} authentication=mschap2 verify-server-certificate=no "
                "add-default-route=no disabled=no"]
    elif kind == "l2tp":
        o = s["l2tp"]
        out += [f"/interface l2tp-client add name={iface} connect-to={host} user={_q(name)} password={_q(password)} "
                f"use-ipsec=yes ipsec-secret={_q(o.get('psk') or '')} allow=mschap2 add-default-route=no disabled=no"]
    elif kind == "pptp":
        out += [f"/interface pptp-client add name={iface} connect-to={host} user={_q(name)} password={_q(password)} "
                "allow=mschap2 add-default-route=no disabled=no"]
    elif kind == "ovpn":
        o = s["openvpn"]
        if o.get("tls_crypt"):
            raise ValueError("RouterOS cannot use tls-crypt: set vpn_servers.openvpn.tls_crypt to false for MikroTik")
        out += [f"/interface ovpn-client add name={iface} connect-to={host} port={o['port']} protocol={o['proto']} "
                f"user={_q(name)} password={_q(password)} mode=ip auth=sha256 cipher=aes256-cbc "
                "verify-server-certificate=no add-default-route=no disabled=no"]
    else:
        raise ValueError(f"unknown type {kind!r}")
    out += [f"/routing table add name={tag} fib",
            f"/ip route add dst-address=0.0.0.0/0 gateway={iface} routing-table={tag} comment={tag}",
            f"/routing rule add src-address={lan} action=lookup-only-in-table table={tag} comment={tag}",
            f"/ip firewall nat add chain=srcnat out-interface={iface} action=masquerade comment={tag}",
            f"# (optional) /ip dns set servers={s['dns']}",
            f"# Remove everything again: /interface remove [find name={iface}]; /ip route remove [find comment={tag}]; "
            f"/routing rule remove [find comment={tag}]; /ip firewall nat remove [find comment={tag}]; "
            f"/routing table remove [find name={tag}]"]
    return "\n".join(out) + "\n"
