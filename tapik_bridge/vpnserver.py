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
import time

from .upstream import ManagedProcess

log = logging.getLogger("tapik-bridge")

IS_WINDOWS = sys.platform == "win32"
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
    need = not all(os.path.isfile(paths[n]) for n in ("ca.crt", "ca.key", "server.crt", "server.key"))
    if not need:   # certificates from an earlier build without key usage are refused by OpenVPN clients
        try:
            with open(paths["server.crt"], "rb") as f:
                x509.load_pem_x509_certificate(f.read()).extensions.get_extension_for_class(x509.KeyUsage)
        except (x509.ExtensionNotFound, ValueError, OSError):
            need = True
    if need:
        now = datetime.datetime.now(datetime.timezone.utc)

        def name(cn):
            return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

        ca_key = ec.generate_private_key(ec.SECP384R1())
        ca = (x509.CertificateBuilder().subject_name(name(common_name + " CA")).issuer_name(name(common_name + " CA"))
              .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=3650))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
              .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                           key_encipherment=False, data_encipherment=False, key_agreement=False,
                                           encipher_only=False, decipher_only=False), critical=True)
              .sign(ca_key, hashes.SHA384()))
        key = ec.generate_private_key(ec.SECP384R1())
        cert = (x509.CertificateBuilder().subject_name(name(common_name)).issuer_name(ca.subject)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=3650))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(digital_signature=True, key_agreement=True, content_commitment=False,
                                             key_encipherment=False, data_encipherment=False, key_cert_sign=False,
                                             crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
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


def _cfgpath(path):
    """A path quoted for an OpenVPN config file (forward slashes work on Windows too)."""
    return '"' + path.replace("\\", "/") + '"'


def openvpn_server_conf(s, directory, windows=None):
    windows = IS_WINDOWS if windows is None else windows
    o = s["openvpn"]
    net = ipaddress.ip_network(o["subnet"])
    p = lambda n: _cfgpath(os.path.join(directory, n))  # noqa: E731
    verify = "auth.bat" if windows else "auth.py"
    lines = [
        f"port {o['port']}", f"proto {o['proto']}", "dev tun" if windows else "dev tapik-ovpn", "topology subnet",
        f"server {net.network_address} {net.netmask}", "keepalive 10 60", "persist-key", "persist-tun",
        f"ca {p('ca.crt')}", f"cert {p('server.crt')}", f"key {p('server.key')}", "dh none",
        "tls-version-min 1.2", "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC",
        "data-ciphers-fallback AES-256-CBC", "auth SHA256",
        "verify-client-cert none", "username-as-common-name", "script-security 3",
        f"auth-user-pass-verify {p(verify)} via-env",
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
def platform_support(name, windows=None):
    """"" when this bridge's system can run the server, else the reason it cannot."""
    windows = IS_WINDOWS if windows is None else windows
    if windows:
        if name != "openvpn":
            return ("not available on a Windows bridge (SSTP/L2TP/PPTP need accel-ppp on Linux, or the Windows Server "
                    "RRAS role with Windows accounts). Use OpenVPN or WireGuard here.")
        return ""
    if not sys.platform.startswith("linux"):
        return "VPN servers run on Linux or Windows only"
    return ""


def is_admin():
    if IS_WINDOWS:
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _find(*names):
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return None


def _run(argv, timeout=900, env=None):
    kwargs = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)} if IS_WINDOWS else {}
    if env:
        kwargs["env"] = dict(os.environ, **env)
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, **kwargs)
    except (OSError, subprocess.TimeoutExpired) as error:
        return subprocess.CompletedProcess(argv, 1, "", str(error))


def find_openvpn(app_dir=""):
    if IS_WINDOWS:
        for base in (os.path.join(app_dir, "bin"), os.path.join(os.environ.get("ProgramFiles", ""), "OpenVPN", "bin"),
                     os.path.join(os.environ.get("ProgramFiles(x86)", ""), "OpenVPN", "bin")):
            path = os.path.join(base, "openvpn.exe")
            if base and os.path.isfile(path):
                return path
        return _find("openvpn.exe")
    return _find("openvpn")


def _install_packages(*packages):
    """Install Linux packages with whatever package manager there is. Returns an error text or ""."""
    env = None
    if shutil.which("apt-get"):
        env = {"DEBIAN_FRONTEND": "noninteractive"}
        _run(["apt-get", "update"], 300, env)
        argv = ["apt-get", "install", "-y", *packages]
    elif shutil.which("dnf"):
        argv = ["dnf", "install", "-y", *packages]
    elif shutil.which("yum"):
        argv = ["yum", "install", "-y", *packages]
    elif shutil.which("apk"):
        argv = ["apk", "add", *packages]
    elif shutil.which("pacman"):
        argv = ["pacman", "-S", "--noconfirm", *packages]
    else:
        return "no known package manager (apt, dnf, yum, apk, pacman)"
    log.info("VPN servers: installing %s ...", " ".join(packages))
    result = _run(argv, 900, env)
    return "" if result.returncode == 0 else (result.stderr or result.stdout or "install failed").strip()[-300:]


def ensure_openvpn(app_dir):
    """Path of openvpn, installing it when it is missing. Returns (path, error)."""
    path = find_openvpn(app_dir)
    if path:
        return path, ""
    if IS_WINDOWS:
        script = os.path.join(app_dir, "setup_windows.ps1")
        if not os.path.isfile(script):
            return None, "OpenVPN is not installed and setup_windows.ps1 was not found"
        log.info("VPN servers: installing OpenVPN for Windows (setup_windows.ps1) ...")
        result = _run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script, "-Role", "server",
                       "-Only", "openvpn", "-NoPause"], 900)
        path = find_openvpn(app_dir)
        return (path, "") if path else (None, "OpenVPN could not be installed (see setup.log): "
                                        + (result.stdout or result.stderr or "")[-200:].strip())
    error = _install_packages("openvpn")
    path = find_openvpn(app_dir)
    return (path, "") if path else (None, "OpenVPN could not be installed: " + error)


def ensure_accel():
    """Path of accel-pppd (Linux), trying a package. Returns (path, error)."""
    path = _find("accel-pppd")
    if path:
        return path, ""
    _install_packages("accel-ppp")
    path = _find("accel-pppd")
    return (path, "") if path else (None, "accel-ppp is not available as a package on this system; build it from "
                                          "https://github.com/accel-ppp/accel-ppp (see its documentation)")


def firewall_rules(s, wanted):
    """(protocol, port, label) the enabled servers listen on."""
    rules = []
    if "openvpn" in wanted:
        rules.append((s["openvpn"]["proto"], s["openvpn"]["port"], "OpenVPN"))
    if "sstp" in wanted:
        rules.append(("tcp", s["sstp"]["port"], "SSTP"))
    if "l2tp" in wanted:
        rules += [("udp", s["l2tp"]["port"], "L2TP"), ("udp", 500, "L2TP IKE"), ("udp", 4500, "L2TP NAT-T")]
    if "pptp" in wanted:
        rules += [("tcp", 1723, "PPTP"), ("gre", 0, "PPTP GRE")]
    return rules


def open_firewall(rules):
    """Allow the ports in the system firewall (ufw, firewalld, iptables, Windows Firewall). Returns notes."""
    notes = []
    for proto, port, label in rules:
        if IS_WINDOWS:
            name = f"Tapik VPN server {label}"
            netsh = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "netsh.exe")
            _run([netsh, "advfirewall", "firewall", "delete", "rule", f"name={name}"], 60)
            argv = [netsh, "advfirewall", "firewall", "add", "rule", f"name={name}", "dir=in", "action=allow",
                    f"protocol={'47' if proto == 'gre' else proto}", "enable=yes", "profile=any"]
            if proto != "gre":
                argv.append(f"localport={port}")
            result = _run(argv, 60)
            ok = result.returncode == 0
        else:
            ok = _linux_firewall("add", proto, port)
        if not ok:
            notes.append(f"could not open {proto.upper()} {port or ''} ({label}) in the firewall: open it yourself")
    return notes


def close_firewall(rules):
    for proto, port, label in rules:
        if IS_WINDOWS:
            netsh = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "netsh.exe")
            _run([netsh, "advfirewall", "firewall", "delete", "rule", f"name=Tapik VPN server {label}"], 60)
        else:
            _linux_firewall("del", proto, port)


def _linux_firewall(action, proto, port):
    ufw, firewalld, iptables = _find("ufw"), _find("firewall-cmd"), _find("iptables")
    spec = f"{port}/{proto}"
    if ufw and "Status: active" in _run([ufw, "status"], 30).stdout and proto != "gre":
        argv = [ufw, "allow", spec] if action == "add" else [ufw, "delete", "allow", spec]
        return _run(argv, 60).returncode == 0
    if firewalld and _run([firewalld, "--state"], 30).returncode == 0 and proto != "gre":
        flag = "--add-port" if action == "add" else "--remove-port"
        done = _run([firewalld, "--permanent", f"{flag}={spec}"], 60).returncode == 0
        _run([firewalld, f"{flag}={spec}"], 60)
        return done
    if iptables:
        rule = ["INPUT", "-p", "47" if proto == "gre" else proto] + (["--dport", str(port)] if proto != "gre" else []) \
            + ["-j", "ACCEPT"]
        exists = _run([iptables, "-C", *rule], 30).returncode == 0
        if action == "add":
            return exists or _run([iptables, "-I", *rule], 30).returncode == 0
        return not exists or _run([iptables, "-D", *rule], 30).returncode == 0
    return False


def swanctl_conf(s):
    """An isolated named VICI connection; no overwrite of /etc/ipsec.*."""
    port = int(s["l2tp"]["port"])
    secret = str(s["l2tp"].get("psk") or "")
    if not secret or any(ord(c) < 32 for c in secret):
        raise ValueError("L2TP requires a non-empty PSK without control characters")
    return ("connections {\n tapik-l2tp {\n  version = 1\n"
            "  proposals = aes256-sha1-modp2048,aes128-sha1-modp1024,3des-sha1-modp1024\n"
            "  local { auth = psk }\n  remote { auth = psk }\n"
            "  children { tapik-l2tp {\n   mode = transport\n"
            f"   local_ts = dynamic[udp/{port}]\n   remote_ts = dynamic[udp]\n"
            "   esp_proposals = aes256-sha1,aes128-sha1,3des-sha1\n"
            "  } }\n }\n}\nsecrets { ike-tapik-l2tp { secret = " + json.dumps(secret, ensure_ascii=False) + " } }\n")


def load_ipsec(s, directory):
    """Load only Tapik's connection into strongSwan's VICI service."""
    binary = _find("swanctl")
    if not binary:
        error = _install_packages("strongswan-swanctl", "charon-systemd")
        binary = _find("swanctl")
        if not binary:
            raise RuntimeError("strongSwan/VICI is missing: " + error)
    if _run([binary, "--stats"], 30).returncode:
        # charon-systemd's distro service. Do not stop or replace another IPsec daemon.
        manager = _find("systemctl")
        if manager:
            _run([manager, "start", "strongswan"], 60)
        if _run([binary, "--stats"], 30).returncode:
            raise RuntimeError("strongSwan VICI is not running; enable the strongswan (charon-systemd) service")
    path = os.path.join(directory, "swanctl.conf")
    _write(path, swanctl_conf(s))
    for what in ("--load-creds", "--load-conns"):
        result = _run([binary, what, "--file", path], 60)
        if result.returncode:
            raise RuntimeError("strongSwan " + what + ": " + (result.stderr or result.stdout)[-300:])
    return binary


class VpnServers:
    def __init__(self, server):
        self.server = server
        self.openvpn = None
        self.accel = None
        self.settings = None
        self.errors = {}
        self.notes = {}
        self._nat = set()
        self._rules = []
        self._logins_sig = None
        self._ipsec_binary = None
        self._ipsec_conf = None

    def may_have_active_classic_tunnel(self):
        """Conservative: never infer a managed daemon has stopped from config alone."""
        return any(x is not None for x in (self.openvpn, self.accel, self._ipsec_binary))

    def _users(self):
        users = {}
        for name, user in self.server.users.items():
            if (user.enabled and user.password and user.block_status() is None
                    and not getattr(user, "require_named_egress", False)):
                users[name] = user.password
        return users

    async def configure(self, cfg, data_dir):
        s = self.settings = settings(cfg)
        wanted = {n for n in PROTOCOLS if s[n]["enabled"]}
        self.errors, self.notes = {}, {}
        for name in sorted(wanted):
            reason = platform_support(name)
            if reason:
                self.errors[name] = reason
                wanted.discard(name)
        if wanted and not is_admin():
            for name in wanted:
                self.errors[name] = ("start the bridge as Administrator (bridge_server.bat does this)" if IS_WINDOWS
                                     else "the bridge must run as root (or with CAP_NET_ADMIN)")
            wanted = set()
        for name, error in self.errors.items():
            log.error("VPN servers: %s: %s", name, error)
        if not wanted:
            await self.stop(keep_errors=True)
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
        app_dir = self.server.router.app_dir
        await self._openvpn(s, directory, app_dir, "openvpn" in wanted)
        await self._accel(s, directory, wanted & {"sstp", "l2tp", "pptp"})
        running = {n for n in wanted if n not in self.errors}
        rules = firewall_rules(s, running)
        if rules != self._rules:
            close_firewall([r for r in self._rules if r not in rules])
            notes = await loop.run_in_executor(None, open_firewall, rules)
            for name in running:
                if notes:
                    self.notes[name] = "; ".join(notes)
            self._rules = rules
        if running:
            await loop.run_in_executor(None, self._enable_forwarding, s, running)

    async def _openvpn(self, s, directory, app_dir, on):
        if not on:
            if self.openvpn:
                await self.openvpn.stop()
                self.openvpn = None
            return
        loop = asyncio.get_running_loop()
        binary, error = await loop.run_in_executor(None, ensure_openvpn, app_dir)
        if not binary:
            self.errors["openvpn"] = error
            log.error("VPN servers: %s", error)
            return
        self._write_logins(directory, openvpn=True, force=True)
        _write(os.path.join(directory, "auth.py"), AUTH_SCRIPT % {"users": os.path.join(directory, "users.json")}, 0o700)
        if IS_WINDOWS:
            python = sys.executable.replace("pythonw.exe", "python.exe")
            _write(os.path.join(directory, "auth.bat"), '@echo off\r\n"%s" -I "%s"\r\nexit /b %%errorlevel%%\r\n'
                   % (python, os.path.join(directory, "auth.py")), 0o700)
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

    async def _stop_ipsec(self):
        if self._ipsec_binary:
            binary = self._ipsec_binary
            terminated = await asyncio.get_running_loop().run_in_executor(
                None, _run, [binary, "--terminate", "--ike", "tapik-l2tp"], 30)
            result = await asyncio.get_running_loop().run_in_executor(
                None, _run, [binary, "--unload-conns", "--name", "tapik-l2tp"], 30)
            if result.returncode or terminated.returncode:
                # Retain ownership following partial failure; retry on the next
                # helper stop. Named-only policies cannot claim this path closed.
                log.warning("Could not confirm Tapik IPsec termination and unload")
                return
            self._ipsec_binary = self._ipsec_conf = None

    async def _accel(self, s, directory, wanted):
        import copy
        wanted = set(wanted)
        loop = asyncio.get_running_loop()
        if "l2tp" in wanted:
            try:
                conf = swanctl_conf(s)
                if conf != self._ipsec_conf:
                    self._ipsec_binary = await loop.run_in_executor(None, load_ipsec, s, directory)
                    self._ipsec_conf = conf
            except (RuntimeError, ValueError, OSError) as error:
                self.errors["l2tp"] = f"IPsec is not ready: {error}"
                log.error("VPN servers: %s", self.errors["l2tp"])
                wanted.discard("l2tp")
                await self._stop_ipsec()
        else:
            await self._stop_ipsec()
        # Failed or disabled IPsec must not silently expose a plain L2TP listener.
        s = copy.deepcopy(s)
        for name in ("sstp", "l2tp", "pptp"):
            s[name]["enabled"] = name in wanted
        if not wanted:
            if self.accel:
                await self.accel.stop()
                self.accel = None
            return
        loop = asyncio.get_running_loop()
        binary, error = await loop.run_in_executor(None, ensure_accel)
        if not binary:
            for name in wanted:
                self.errors[name] = error
            log.error("VPN servers: %s", error)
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
        """IP forwarding and NAT for the VPN subnets. Failures are noted in the panel, never fatal."""
        subnets = []
        if "openvpn" in wanted:
            subnets.append(s["openvpn"]["subnet"])
        if wanted & {"sstp", "l2tp", "pptp"}:
            subnets.append(s["ppp_subnet"])
        if IS_WINDOWS:
            time.sleep(6)   # the OpenVPN adapter must exist before WinNAT can use its subnet
            script = "Get-NetIPInterface -AddressFamily IPv4 | Set-NetIPInterface -Forwarding Enabled; "
            for subnet in subnets:
                name = "TapikVPN-" + subnet.replace("/", "-")
                script += (f"if (-not (Get-NetNat -Name '{name}' -ErrorAction SilentlyContinue)) "
                           f"{{ New-NetNat -Name '{name}' -InternalIPInterfaceAddressPrefix '{subnet}' | Out-Null }}; ")
            result = _run(["powershell", "-NoProfile", "-Command", script], 120)
            if result.returncode != 0:
                self.notes["openvpn"] = ("NAT could not be set up (" + (result.stderr or "").strip()[-150:]
                                         + "): clients connect but cannot reach the internet")
                log.warning("VPN servers: %s", self.notes["openvpn"])
            else:
                self._nat.update(subnets)
            return
        try:
            with open("/proc/sys/net/ipv4/ip_forward", "w") as f:
                f.write("1")
        except OSError as error:
            log.warning("VPN servers: cannot turn on IP forwarding: %s", error)
        iptables = _find("iptables")
        if not iptables:
            error = _install_packages("iptables")
            iptables = _find("iptables")
            if not iptables:
                self.notes["openvpn"] = f"iptables is missing ({error}): add NAT for {', '.join(subnets)} yourself"
                return
        for subnet in subnets:
            check = [iptables, "-t", "nat", "-C", "POSTROUTING", "-s", subnet, "-j", "MASQUERADE"]
            if _run(check, 30).returncode != 0:
                result = _run([iptables, "-t", "nat", "-A", "POSTROUTING", "-s", subnet, "-j", "MASQUERADE"], 30)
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

    async def stop(self, keep_errors=False):
        await self._stop_ipsec()
        for attr in ("openvpn", "accel"):
            proc = getattr(self, attr)
            if proc is not None:
                process = getattr(proc, "process", None)
                await proc.stop()
                if process is not None and process.returncode is None:
                    await asyncio.wait_for(process.wait(), 5)
                setattr(self, attr, None)
                log.info("VPN servers: %s stopped", attr)
        loop = asyncio.get_running_loop()
        if self._rules:
            await loop.run_in_executor(None, close_firewall, self._rules)
            self._rules = []
        for subnet in list(self._nat):
            if IS_WINDOWS:
                _run(["powershell", "-NoProfile", "-Command",
                      f"Remove-NetNat -Name 'TapikVPN-{subnet.replace('/', '-')}' -Confirm:$false"], 60)
            elif _find("iptables"):
                _run([_find("iptables"), "-t", "nat", "-D", "POSTROUTING", "-s", subnet, "-j", "MASQUERADE"], 30)
            self._nat.discard(subnet)
        if not keep_errors:
            self.errors, self.notes = {}, {}

    def status(self):
        s = self.settings
        if not s or not any(s[n]["enabled"] for n in PROTOCOLS):
            return {"enabled": False}
        running = {"openvpn": bool(self.openvpn)}
        for name in ("sstp", "l2tp", "pptp"):
            running[name] = bool(self.accel) and s[name]["enabled"]
        return {"enabled": True, "servers": {
            n: {"enabled": s[n]["enabled"], "running": running[n] and n not in self.errors,
                "port": s[n].get("port"), "error": self.errors.get(n, ""), "note": self.notes.get(n, "")}
            for n in PROTOCOLS}}


# ------------------------------------------------------------------ files for clients
def export(cfg, data_dir, name, kind, host="", lan="192.168.88.0/24"):
    """Client file for one user: kind "ovpn" (a .ovpn file) or "mikrotik-<type>" (RouterOS commands).
    Raises ValueError with a readable message."""
    entry = next((u for u in cfg.get("users") or [] if u.get("name") == name), None)
    if entry is None:
        raise ValueError(f"no user named {name}")
    s = settings(cfg)
    if not host:
        host = s["endpoint"]
    if not host:
        from .admin import guess_public_ip
        host = guess_public_ip()
    if kind == "ovpn":
        if not s["openvpn"]["enabled"]:
            raise ValueError("The OpenVPN server is off: switch it on first")
        directory = os.path.join(data_dir, "vpnserver")
        if not os.path.isfile(os.path.join(directory, "ca.crt")):
            raise ValueError("The OpenVPN server has not started yet (no certificates): save, wait a few seconds, retry")
        return openvpn_client_conf(s, directory, host, name)
    if kind == "wireguard":
        from .wireguard import client_conf, load_state, settings as wg_settings
        wg = wg_settings(cfg)
        if not wg["enabled"]:
            raise ValueError("The WireGuard server is off: switch it on first")
        state = load_state(data_dir)
        peer = state["peers"].get(name) or {}
        if not peer.get("address") or not state["server"].get("public_key"):
            raise ValueError("No WireGuard key yet: start the bridge with WireGuard on, wait a few seconds, retry")
        info = {"port": wg["port"], "public_key": state["server"]["public_key"], "private_key": peer["private_key"],
                "address": peer["address"], "dns": wg["dns"], "mtu": wg["mtu"], "keepalive": wg["keepalive"]}
        return client_conf(info, wg["endpoint"] or host, name)
    mtype = kind.split("-", 1)[1]
    wg_info = None
    if mtype == "wireguard":
        from .wireguard import load_state, settings as wg_settings
        wg = wg_settings(cfg)
        state = load_state(data_dir)
        peer = state["peers"].get(name) or {}
        if not wg["enabled"]:
            raise ValueError("The WireGuard server is off: switch it on first (WireGuard box above)")
        if not peer.get("address") or not state["server"].get("public_key"):
            raise ValueError("No WireGuard key yet: start the bridge with WireGuard on, wait a few seconds, retry")
        wg_info = {"port": wg["port"], "public_key": state["server"]["public_key"],
                   "private_key": peer["private_key"], "address": peer["address"], "mtu": wg["mtu"],
                   "keepalive": wg["keepalive"]}
        host = wg["endpoint"] or host
    elif mtype in PROTOCOLS and mtype != "openvpn" and not s[mtype]["enabled"]:
        raise ValueError(f"The {mtype.upper()} server is off")
    elif mtype == "ovpn" and not s["openvpn"]["enabled"]:
        raise ValueError("The OpenVPN server is off")
    return mikrotik_script(mtype, s, name, str(entry.get("password", "")), host, lan, wg_info)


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
                f"persistent-keepalive={int(wg_info.get('keepalive', 25) or 0)}s",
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
            raise ValueError("MikroTik cannot use OpenVPN tls-crypt: untick 'OpenVPN tls-crypt' in the Servers tab (or admin vpnserver openvpn on --no-tls-crypt), save, then give the users new .ovpn files")
        out += [f"/interface ovpn-client add name={iface} connect-to={host} port={o['port']} protocol={o['proto']} "
                f"user={_q(name)} password={_q(password)} mode=ip auth=sha256 cipher=aes256-cbc "
                "verify-server-certificate=no add-default-route=no disabled=no"]
    else:
        raise ValueError(f"unknown type {kind!r}")
    out += [f"/routing table add name={tag} fib",
            f"/ip route add dst-address=0.0.0.0/0 gateway={iface} routing-table={tag} comment={tag}",
            # local and private destinations (router, other LANs) keep the normal way
            *[f"/routing rule add src-address={lan} dst-address={net} action=lookup table=main comment={tag}"
              for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")],
            f"/routing rule add src-address={lan} action=lookup-only-in-table table={tag} comment={tag}",
            f"/ip firewall nat add chain=srcnat out-interface={iface} action=masquerade comment={tag}",
            f"# (optional) /ip dns set servers={s['dns']}",
            f"# Remove everything again: /interface remove [find name={iface}]; /ip route remove [find comment={tag}]; "
            f"/routing rule remove [find comment={tag}]; /ip firewall nat remove [find comment={tag}]; "
            f"/routing table remove [find name={tag}]"]
    return "\n".join(out) + "\n"
