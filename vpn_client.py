import collections
import ctypes
import faulthandler
import queue
import traceback
import ipaddress
import json
import os
import platform
import sys
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request
import winreg
from tapik_bridge.windows_network import FirewallPolicy, ProxyState, checked_ps, ps_literal, AL_PREFIX
_PROXY_STATE = ProxyState(os.path.join(os.path.dirname(os.path.abspath(__file__)), "proxy_recovery.json"))
from tkinter import filedialog, messagebox
import customtkinter as ctk
from tapik_bridge.client import BridgeClient, BridgeError, apply_windows_update
from tapik_bridge.client_service_routing import PROFILE_KEY as SERVICE_KEY
from tapik_bridge.windows_egress import (
    LOCAL_MODE, MODE_LABELS, PROFILE_KEY, NamedEgressCancelled, consent_text, current_scope,
    has_named_egress, preview as named_egress_preview, profile_mode, route_for_profile,
    save_profile_mode, scope_label, start_named_proxy,
)
from tapik_bridge.charts import DARK, SpeedGraph, fmt_bytes, fmt_rate
from tapik_bridge.tray import TrayIcon, asset, set_app_id, set_window_icon
from tapik_bridge.routing import (
    DEFAULT_SERVICES, SERVICE_GROUPS, UPDATE_DOMAINS, normalize_service_entry, services_match)
from tapik_bridge import github_update, winproc
from tapik_bridge.windows_ui import build_shell, build_connection
from tapik_bridge.links import LinkError, is_endpoint, link_to_outbound, parse_wireguard_conf

try:
    import psutil
except ImportError:
    psutil = None

# --- تنظیمات ظاهری ---
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

PROFILES_FILE = "profiles.json"
DIRECT_SMART_DNS_PROFILE = "Direct Smart DNS (HTTPS test only)"
from tapik_bridge.windows_direct_proxy_session import (
    DIRECT_PROXY_PROFILE, DIRECT_PROFILE_TYPES, WindowsDirectProxySession, is_direct_profile, proxy_profile_config)
from tapik_bridge.windows_runtime_session import RUNTIME_PROFILE, WindowsRuntimeSession, runtime_profile, runtime_port
SETTINGS_FILE = "settings.json"
VPN_CONN_NAME = "MyCustomVPN_Temp"
FW_RULE_PREFIX = "MyVPN_KS_"
CREATE_NO_WINDOW = 0x08000000
BRIDGE_LOCAL_PORT = 10808
BRIDGE_KNOWN_HOSTS_FILE = "bridge_known_hosts.json"
CLIENT_VERSION = "1.0.2"
# Profiles whose TUN routing is built by the client (selected-services mode applies to these).
ROUTED_PROTOCOLS = ("Tapik Bridge", "VLESS / Trojan Link", "WireGuard", "SOCKS5", "HTTP Proxy")
UPDATES_DIR = "updates"
ERROR_LOG = "client_error.log"
LOG_MAX_LINES = 4000

APP_DIR = os.path.dirname(os.path.abspath(__file__))


def _setup_crash_logging():
    """pythonw has no console: keep every error, even a crash inside Tcl/Tk, in client_error.log."""
    try:
        stream = open(os.path.join(APP_DIR, ERROR_LOG), "a", encoding="utf-8", buffering=1)
    except OSError:
        return
    if sys.stderr is None:
        sys.stderr = stream
    if sys.stdout is None:
        sys.stdout = stream
    try:
        faulthandler.enable(file=stream, all_threads=True)
    except Exception:
        pass

    def write(kind, exc_type, exc, tb):
        try:
            stream.write(f"\n=== {time.strftime('%Y-%m-%d %H:%M:%S')} {kind} (TapikVPN {CLIENT_VERSION}) ===\n")
            stream.write("".join(traceback.format_exception(exc_type, exc, tb)))
        except Exception:
            pass

    sys.excepthook = lambda t, e, tb: write("error", t, e, tb)
    threading.excepthook = lambda args: write(f"error in thread {args.thread.name if args.thread else '?'}",
                                              args.exc_type, args.exc_value, args.exc_traceback)
    return write


CRASH_WRITER = _setup_crash_logging()
PROCESS_JOB = winproc.ProcessJob()


def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def run_hidden(cmd):
    return subprocess.run(
        cmd, capture_output=True, text=True, errors="replace", creationflags=CREATE_NO_WINDOW
    )


def set_windows_system_proxy(enable: bool, proxy_server: str = ""):
    _PROXY_STATE.set(enable, proxy_server)


def resolve_host_ips(host: str):
    """IPv4 addresses first, then IPv6 (a bridge may be reached over IPv6 too)."""
    if not host:
        return []
    clean_host = host.strip()
    if "://" in clean_host:
        clean_host = clean_host.split("://", 1)[1]
    clean_host = clean_host.split("/", 1)[0]
    if clean_host.startswith("["):
        clean_host = clean_host[1:].split("]", 1)[0]
    elif clean_host.count(":") == 1:
        clean_host = clean_host.split(":", 1)[0]
    try:
        return [str(ipaddress.ip_address(clean_host))]
    except ValueError:
        pass
    v4, v6 = [], []
    try:
        for info in socket.getaddrinfo(clean_host, None):
            ip = info[4][0].split("%", 1)[0]
            target = v6 if ":" in ip else v4
            if ip not in target:
                target.append(ip)
    except Exception:
        pass
    try:
        from tapik_bridge.dohresolve import SINKHOLE_PREFIXES, bogus
        if not (v4 + v6) or any(ip.startswith(SINKHOLE_PREFIXES) for ip in v4 + v6):
            # Poisoned (filter sinkhole) or no answer from the system resolver: ask bare-IP DoH instead.
            from tapik_bridge.wgprep import doh_resolver
            good = [ip for ip in doh_resolver(timeout=3.0)(clean_host) if not bogus(ip)]
            if good:
                return [ip for ip in good if ":" not in ip] + [ip for ip in good if ":" in ip]
    except Exception:
        pass
    return v4 + v6


def adapter_counters():
    """{adapter name: (bytes_sent, bytes_received)} for every network adapter (psutil)."""
    if psutil is None:
        return {}
    try:
        return {name: (c.bytes_sent, c.bytes_recv) for name, c in psutil.net_io_counters(pernic=True).items()}
    except Exception:
        return {}

import base64
from urllib.parse import parse_qs, unquote


def _b64_decode(s: str) -> str:
    s = s.strip().replace("-", "+").replace("_", "/")
    pad = len(s) % 4
    if pad:
        s += "=" * (4 - pad)
    return base64.b64decode(s).decode("utf-8", errors="replace")


def parse_proxy_link(link: str) -> dict:
    """تبدیل مستقیم لینک vless:// یا trojan:// به دیکشنری outbound برای Sing-box"""
    raw = link.strip()
    if not (raw.startswith("vless://") or raw.startswith("trojan://")):
        # vmess, ss, hysteria2, tuic, socks, http, wireguard:// or a WireGuard .conf
        try:
            return link_to_outbound(raw, tag="proxy")
        except LinkError as error:
            raise ValueError(str(error))

    scheme, rest = raw.split("://", 1)
    if "#" in rest:
        rest, _remark = rest.split("#", 1)

    query_str = ""
    if "?" in rest:
        rest, query_str = rest.split("?", 1)

    if "@" not in rest:
        raise ValueError("فرمت لینک نامعتبر است (کاربر/رمز و آدرس سرور یافت نشد).")

    userinfo, hostport = rest.rsplit("@", 1)
    userinfo = unquote(userinfo)

    if hostport.startswith("["):
        if "]:" in hostport:
            host, port_s = hostport[1:].split("]:", 1)
        else:
            host, port_s = hostport[1:].rstrip("]"), "443"
    else:
        if ":" not in hostport:
            raise ValueError("پورت سرور در لینک مشخص نشده است.")
        host, port_s = hostport.rsplit(":", 1)

    host = unquote(host).strip()
    port = int(port_s.strip())
    qs = {k.lower(): v[0] for k, v in parse_qs(query_str, keep_blank_values=True).items()}

    security = qs.get("security", "none").lower()
    net_type = qs.get("type", "tcp").lower()
    sni = qs.get("sni", qs.get("peer", ""))
    alpn_raw = qs.get("alpn", "")
    fp = qs.get("fp", "chrome")

    tls_cfg = None
    if security in ("tls", "reality"):
        tls_cfg = {
            "enabled": True,
            "server_name": sni or host,
            "insecure": qs.get("allowinsecure", "0") in ("1", "true", "yes"),
        }
        if alpn_raw:
            tls_cfg["alpn"] = [x.strip() for x in unquote(alpn_raw).split(",") if x.strip()]
        if fp:
            tls_cfg["utls"] = {"enabled": True, "fingerprint": fp}
        if security == "reality":
            tls_cfg["reality"] = {
                "enabled": True,
                "public_key": qs.get("pbk", ""),
                "short_id": qs.get("sid", ""),
            }

    transport_cfg = None
    if net_type == "ws":
        transport_cfg = {
            "type": "ws",
            "path": unquote(qs.get("path", "/")),
        }
        ws_host = unquote(qs.get("host", sni or host))
        if ws_host:
            transport_cfg["headers"] = {"Host": ws_host}
    elif net_type == "grpc":
        transport_cfg = {
            "type": "grpc",
            "service_name": unquote(qs.get("servicename", "")),
        }
    elif net_type == "http":
        transport_cfg = {
            "type": "http",
            "path": unquote(qs.get("path", "/")),
        }
        h_host = unquote(qs.get("host", ""))
        if h_host:
            transport_cfg["host"] = [x.strip() for x in h_host.split(",") if x.strip()]

    if scheme == "vless":
        outbound = {
            "type": "vless",
            "tag": "proxy",
            "server": host,
            "server_port": port,
            "uuid": userinfo,
            "packet_encoding": "xudp",
        }
        flow = qs.get("flow", "")
        if flow:
            outbound["flow"] = flow
    else:
        outbound = {
            "type": "trojan",
            "tag": "proxy",
            "server": host,
            "server_port": port,
            "password": userinfo,
        }

    if tls_cfg:
        outbound["tls"] = tls_cfg
    if transport_cfg:
        outbound["transport"] = transport_cfg

    return outbound


def physical_dns_servers():
    """IPv4 DNS servers of the adapter that has the default route (before the TUN is up)."""
    ps = (
        "$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
        "Where-Object { $_.InterfaceAlias -notlike '*MyVPN*' } | Sort-Object RouteMetric | Select-Object -First 1; "
        "if ($r) { (Get-DnsClientServerAddress -InterfaceIndex $r.ifIndex -AddressFamily IPv4 "
        "-ErrorAction SilentlyContinue).ServerAddresses -join ',' }"
    )
    servers = []
    try:
        out = run_hidden(["powershell", "-NoProfile", "-Command", ps]).stdout or ""
        for item in out.strip().split(","):
            item = item.strip()
            try:
                ip = ipaddress.ip_address(item)
            except ValueError:
                continue
            if ip.version == 4 and not ip.is_loopback and not ip.is_unspecified and item != "172.19.0.2":
                servers.append(item)
    except Exception:
        pass
    return servers


def physical_has_ipv6():
    """True when the normal internet connection (not the TUN) has a working IPv6 default route."""
    ps = (
        "$r = Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue | Where-Object { "
        "$_.InterfaceAlias -notlike '*MyVPN*' -and $_.InterfaceAlias -notlike '*Teredo*' -and "
        "$_.InterfaceAlias -notlike '*isatap*' -and $_.InterfaceAlias -notlike '*6to4*' }; "
        "foreach ($x in $r) { if (Get-NetIPAddress -InterfaceIndex $x.ifIndex -AddressFamily IPv6 "
        "-PrefixOrigin RouterAdvertisement,Dhcp,Manual -ErrorAction SilentlyContinue | "
        "Where-Object { $_.IPAddress -like '2*' -or $_.IPAddress -like '3*' }) { 'yes'; break } }"
    )
    try:
        return "yes" in (run_hidden(["powershell", "-NoProfile", "-Command", ps]).stdout or "")
    except Exception:
        return False


FAKEIP_RANGE = "198.18.0.0/15"

# The client's own "Public IP" check must show the tunnel's exit, also in selected-services mode.
IP_CHECK_DOMAINS = ["ipwho.is", "ip-api.com", "ipify.org", "ident.me"]
IP_CHECK_CIDRS = ["1.1.1.1/32"]


def der_to_pem(der):
    body = base64.b64encode(der).decode("ascii")
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"


def vless_uuid(username, password):
    """Same default VLESS UUID as the bridge server (tapik_bridge/inbounds.py)."""
    import uuid
    return str(uuid.uuid5(uuid.UUID("6f0c1e4a-7d2b-4c39-9a51-2b8e3f6d9a10"), f"{username}:{password}"))


def build_singbox_config_from_outbound(outbound: dict, experimental_tor_fakeip=False) -> dict:
    is_tor_socks = (
        outbound.get("type") == "socks"
        and outbound.get("server") in ("127.0.0.1", "localhost")
        and int(outbound.get("server_port", 0)) == 9050
    )
    if is_tor_socks:
        config = {
            "log": {"level": "info", "timestamp": True},
            "dns": {
                "servers": [
                    {
                        "type": "udp",
                        "tag": "remote",
                        "server": "127.0.0.1",
                        "server_port": 9053,
                    }
                ],
                "final": "remote",
            },
            "inbounds": [
                {
                    "type": "tun",
                    "tag": "tun-in",
                    "interface_name": "MyVPN_TUN",
                    "address": ["172.19.0.1/30"],
                    "auto_route": True,
                    "strict_route": True,
                }
            ],
            "outbounds": [
                outbound,
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"},
            ],
            "route": {
                "auto_detect_interface": True,
                "default_domain_resolver": "remote",
                "rules": [
                    {"process_name": ["tor.exe", "lyrebird.exe", "snowflake-client.exe"], "outbound": "direct"},
                    {"protocol": "dns", "action": "hijack-dns"},
                    {"network": "udp", "action": "reject"},
                ],
                "final": "proxy",
            },
        }
        if experimental_tor_fakeip:
            config["dns"]["servers"].extend([
                {"type": "fakeip", "tag": "fake", "inet4_range": "198.18.0.0/15", "inet6_range": "fc00::/18"},
                {"type": "udp", "tag": "bootstrap", "server": "1.1.1.1"},
            ])
            config["dns"]["rules"] = [
                {"process_name": ["tor.exe", "lyrebird.exe", "snowflake-client.exe"], "server": "bootstrap"},
                {"query_type": ["A", "AAAA"], "server": "fake"},
            ]
            config["inbounds"][0]["address"].append("fdfe:dcba:9876::1/126")
            config["route"]["default_domain_resolver"] = "bootstrap"
            config["route"]["rules"] = [
                {"action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                {"process_name": ["tor.exe", "lyrebird.exe", "snowflake-client.exe"], "outbound": "direct"},
                {"network": "udp", "action": "reject"},
            ]
        return config

    return {
        "log": {"level": "info", "timestamp": True},
        "dns": {
            "servers": [
                {
                    "type": "https",
                    "tag": "remote",
                    "server": "1.1.1.1",
                    "server_port": 443,
                    "detour": "proxy",
                },
                {
                    "type": "https",
                    "tag": "local",
                    "server": "1.1.1.1",
                    "server_port": 443,
                },
            ],
            "final": "remote",
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": "MyVPN_TUN",
                "address": ["172.19.0.1/30"],
                "auto_route": True,
                "strict_route": True,
            }
        ],
        "outbounds": [
            outbound,
            {"type": "block", "tag": "block"},
        ],
        "route": {
            # Without this sing-box's own connection to the VPN server would be routed back into the
            # TUN: a traffic loop that eats bandwidth (and never connects).
            "auto_detect_interface": True,
            "default_domain_resolver": "local",
            # "protocol: dns" only matches after sniffing; without it DNS was not hijacked.
            "rules": [{"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"}],
            "final": "proxy",
        },
    }


def place_endpoints(config):
    """sing-box wants WireGuard in "endpoints", not "outbounds" (same tag works for routing)."""
    outbounds = config.get("outbounds", [])
    endpoints = [o for o in outbounds if is_endpoint(o)]
    if endpoints:
        config["outbounds"] = [o for o in outbounds if not is_endpoint(o)]
        for endpoint in endpoints:
            endpoint.pop("_dns", None)
        config.setdefault("endpoints", []).extend(endpoints)
    return config


def wireguard_peer_hosts(outbound):
    return [p.get("address", "") for p in outbound.get("peers", []) if p.get("address")]


class KillSwitchManager:
    def __init__(self, log_fn):
        self.log = log_fn
        self.active = False
        self.policy = FirewallPolicy(run_hidden)

    def enable(self, allowed_ips=None):
        if not is_admin():
            raise RuntimeError("Administrator privileges required for Kill Switch")
        if self.active:
            return True
        self.policy.capture()
        try:
            # Keep LAN/loopback and the tunnel endpoint reachable (Windows never filters ::1 and rejects it
            # in a rule). This group's
            # cleanup must never delete Anti-Leak's independent group.
            script = (
                'New-NetFirewallRule -DisplayName "MyVPN_KS_AllowLAN" -Direction Outbound -Action Allow '
                '-RemoteAddress 127.0.0.1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16 | Out-Null; '
                'New-NetFirewallRule -DisplayName "MyVPN_KS_AllowVPNInterface" -Direction Outbound -Action Allow '
                '-InterfaceType RemoteAccess | Out-Null; '
            )
            if allowed_ips:
                ips = ",".join(str(ipaddress.ip_address(ip)) for ip in allowed_ips)
                script += ('New-NetFirewallRule -DisplayName "MyVPN_KS_AllowVPNServer" -Direction Outbound '
                           '-Action Allow -RemoteAddress ' + ips + ' | Out-Null; ')
            script += ("if (Get-NetAdapter -Name 'MyVPN_TUN' -ErrorAction SilentlyContinue) { "
                       'New-NetFirewallRule -DisplayName "MyVPN_KS_AllowTUN" -Direction Outbound -Action Allow '
                       '-InterfaceAlias "MyVPN_TUN" | Out-Null }; ')
            # Tor's dynamic relay/transport endpoints cannot be predicted by DNS.
            # "Iran direct": sing-box itself sends only the listed domestic destinations outside the tunnel.
            for path in getattr(self, "direct_programs", None) or []:
                script += ('New-NetFirewallRule -DisplayName "MyVPN_KS_AllowDirect" -Direction Outbound '
                           '-Action Allow -Program ' + ps_literal(os.path.abspath(path)) + ' | Out-Null; ')
            if getattr(self, "tor_paths", None):
                for path in self.tor_paths:
                    script += ('New-NetFirewallRule -DisplayName "MyVPN_KS_AllowTor" -Direction Outbound '
                               '-Action Allow -Program ' + ps_literal(os.path.abspath(path)) + ' | Out-Null; ')
            checked_ps(run_hidden, script)
            self.policy.lock()
            self.active = True
            self.log("[KillSwitch] Active. Previous firewall policies are saved for recovery.")
            return True
        except Exception:
            self.disable(silent=True)
            raise

    def disable(self, silent=False):
        if not self.active and self.policy.saved is None:
            return
        if not is_admin():
            raise RuntimeError("Administrator privileges required to restore the firewall")
        checked_ps(run_hidden, 'Get-NetFirewallRule -DisplayName "MyVPN_KS_*" -ErrorAction SilentlyContinue '
                   '| Remove-NetFirewallRule')
        self.policy.restore()
        self.active = False
        if not silent:
            self.log("[KillSwitch] Previous firewall policies restored.")


class LeakProtectionManager:
    def __init__(self, log_fn, recovery_path=None):
        self.log = log_fn
        self.recovery_path = recovery_path
        self.active = bool(recovery_path and os.path.exists(recovery_path))

    def enable_protection(self, protocol="SSTP", ipv6_rule="all"):
        if not is_admin():
            raise RuntimeError("Administrator privileges required for Anti-Leak")
        if self.active:
            return True
        # InterfaceType Lan also matches virtual Ethernet/TUN devices on Windows.
        # Block only physical adapters, preserving DNS traffic inside the tunnel.
        # Do not overwrite negotiated DNS, metrics, or the user's SMHNR registry policy.
        # Windows refuses a rule for an adapter without an IP interface ("The specified interface was not found"):
        # disabled, not present, or a member of a virtual switch, team or bridge. Those carry no IP traffic of their
        # own; the switch, team or bridge that has the default route is protected instead. Each adapter gets its own
        # rules and only an adapter that is in use must succeed.
        # It also rejects the prefix ::/0, so all IPv6 is written as two halves.
        ipv6 = ("New-NetFirewallRule -DisplayName 'MyVPN_AL_IPv6' -Direction Outbound -Action Block "
                "-InterfaceAlias $a.Name -RemoteAddress '::/1','8000::/1' -ErrorAction Stop | Out-Null;"
                if ipv6_rule != "none" else "")
        # QUIC is rejected inside generated TUN configs; blocking physical UDP/443
        # would also kill VPN protocols whose own endpoint uses that port.
        # -DisplayName and -Enabled belong to different parameter sets of Get-NetFirewallRule: using both always
        # fails, so the state is filtered afterwards.
        script = """
          $ip = @((Get-NetIPInterface).ifIndex);
          $gateway = @((Get-NetRoute -DestinationPrefix '0.0.0.0/0','::/0' -ErrorAction SilentlyContinue).ifIndex);
          $phys = @(Get-NetAdapter -Physical | Where-Object { $_.ifIndex -in $ip });
          $phys += @(Get-NetAdapter | Where-Object { $_.ifIndex -in $gateway -and $_.ifIndex -notin $phys.ifIndex -and
              $_.InterfaceDescription -match '^(Hyper-V Virtual Ethernet|Microsoft Network Adapter Multiplexor|(Microsoft )?MAC Bridge|Microsoft Network Bridge)' });
          if (-not $phys.Count) { throw 'No physical network adapter found for Anti-Leak' };
          $done = 0;
          foreach ($a in $phys) {
            try {
              New-NetFirewallRule -DisplayName 'MyVPN_AL_DNS_UDP' -Direction Outbound -Action Block -InterfaceAlias $a.Name -Protocol UDP -RemotePort 53 -ErrorAction Stop | Out-Null;
              New-NetFirewallRule -DisplayName 'MyVPN_AL_DNS_TCP' -Direction Outbound -Action Block -InterfaceAlias $a.Name -Protocol TCP -RemotePort 53 -ErrorAction Stop | Out-Null;
              """ + ipv6 + """
              $done++
            } catch {
              if ($a.Status -eq 'Up') { throw "Anti-Leak could not protect adapter '$($a.Name)': $($_.Exception.Message)" }
              "Adapter '$($a.Name)' ($($a.Status)) has no Anti-Leak rules: $($_.Exception.Message)"
            }
          };
          if (-not $done) { throw 'No network adapter could be protected by Anti-Leak' };
          $rules = @(Get-NetFirewallRule -DisplayName 'MyVPN_AL_*' | Where-Object { $_.Enabled -eq 'True' });
          if ($rules.Count -lt 2 * $done) { throw 'Anti-Leak rules could not be verified' }
        """
        if self.recovery_path:
            with open(self.recovery_path, "w", encoding="utf-8") as f:
                json.dump({"owner": "TapikVPN", "rules": "MyVPN_AL_*"}, f)
        try:
            notes = checked_ps(run_hidden, script)
        except Exception:
            checked_ps(run_hidden, "Get-NetFirewallRule -DisplayName 'MyVPN_AL_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule")
            if self.recovery_path and os.path.exists(self.recovery_path):
                os.remove(self.recovery_path)
            raise
        self.active = True
        for note in filter(None, map(str.strip, notes.splitlines())):
            self.log(f"[Anti-Leak WARNING] {note}")
        self.log("[Anti-Leak] Physical DNS blocked; tunnel DNS and existing adapter settings preserved.")
        return True

    def disable_protection(self):
        if not self.active:
            return
        checked_ps(run_hidden, "Get-NetFirewallRule -DisplayName 'MyVPN_AL_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule")
        self.active = False
        if self.recovery_path and os.path.exists(self.recovery_path):
            os.remove(self.recovery_path)
        self.log("[Anti-Leak] Rules removed; original DNS and interface metrics were not changed.")


class VPNClientApp(ctk.CTk):
    def __init__(self):
        self._ui_queue = queue.SimpleQueue()
        self._log_lines = collections.deque()
        self._log_lock = threading.Lock()
        super().__init__()

        self.title(f"TapikVPN {CLIENT_VERSION}")
        self.geometry("1120x780")
        self.minsize(960, 720)
        set_window_icon(self, "tapik")

        self._invalid_configs = set()
        self.profiles = self.load_json(PROFILES_FILE, [])
        self.settings = self.load_json(SETTINGS_FILE, {
            "kill_switch": False,
            "anti_leak": True,
            "split_mode": "Off",
            "split_apps": []
        })

        self.selected_profile_idx = None
        self.is_connected = False
        self.is_connecting = False
        self.is_disconnecting = False
        self.direct_smart_dns_running = False
        self.direct_smart_dns_cancelled = False
        self.direct_proxy_session = None
        self.direct_proxy_worker = None
        self.direct_proxy_window = None
        self._public_ip_busy = False
        self._bridge_update_busy = False
        self.connection_worker = None
        self.setup_process = None
        self.cancel_requested = False
        self.active_protocol = None
        self.emergency_active = False
        self.active_proxy_mode = None
        self.active_process = None
        self.bridge_client = None
        self.bridge_meta = None  # (address used to reach the bridge, bridge has IPv6)
        self.current_server_ips = []
        self.temp_files = []
        self.watchdog_stop = threading.Event()
        self.traffic_stop = threading.Event()
        self.session_start_time = None
        self.vpn_adapter = None
        self.adapters_before = set()
        self.quitting = False

        self.ks_manager = KillSwitchManager(self.log)
        self.leak_manager = LeakProtectionManager(self.log, os.path.join(APP_DIR, "antileak_recovery.json"))

        self.build_ui()
        for state in (self.ks_manager.policy, _PROXY_STATE):
            if getattr(state, "error", None):
                self.log(f"[Recovery ERROR] {state.error}")
        if self.leak_manager.active:
            try:
                self.leak_manager.disable_protection()
            except Exception as error:
                self.log(f"[Recovery ERROR] {error}; run as Administrator to remove old Anti-Leak rules.")
        if _PROXY_STATE.saved is not None:
            try:
                set_windows_system_proxy(False)
            except Exception as error:
                self.log(f"[Recovery ERROR] Previous proxy could not be restored: {error}")
        if self.ks_manager.policy.saved is not None:
            try:
                self.ks_manager.disable(silent=True)
                self.log("[Recovery] Previous session's firewall state restored.")
            except Exception as error:
                self.log(f"[Recovery ERROR] {error}; run as Administrator to restore the saved firewall policy.")
        self._stop_orphans()
        super().after(60, self._drain_ui)
        self.refresh_profile_list()
        self.refresh_split_apps_list()
        self.update_public_ip()
        if self.settings.get("auto_update_check", True):
            super().after(8000, lambda: self.check_github_update(silent=True))

        if not self.settings.get("device_id"):
            self.settings["device_id"] = os.urandom(8).hex()
            self.save_json(SETTINGS_FILE, self.settings)
        self.protocol("WM_DELETE_WINDOW", self.on_closing)
        self.tray = TrayIcon(f"TapikVPN {CLIENT_VERSION}", asset("tapik.png"),
                             on_open=lambda: self.after(0, self.show_window),
                             items=[("Connect / Disconnect", lambda: self.after(0, self.toggle_connection))],
                             on_exit=lambda: self.after(0, self.quit_app))
        self.has_tray = self.tray.start()

    # ------------------------------------------------------------ thread safety
    def after(self, ms, func=None, *args):
        """Tk may only be used from the main thread. Worker threads (connection, bridge, tray,
        traffic monitor) hand their UI work to the main loop through a queue instead."""
        if threading.current_thread() is not threading.main_thread():
            self._ui_queue.put((ms, func, args))
            return None
        return super().after(ms, func, *args)

    def _drain_ui(self):
        try:
            for _ in range(200):
                try:
                    ms, func, args = self._ui_queue.get_nowait()
                except queue.Empty:
                    break
                if func is None:
                    continue
                if ms:
                    super().after(ms, func, *args)
                    continue
                try:
                    func(*args)
                except Exception:
                    self.report_callback_exception(*sys.exc_info())
            self._flush_log()
        finally:
            super().after(60, self._drain_ui)

    def report_callback_exception(self, exc_type, exc, tb):
        if CRASH_WRITER:
            CRASH_WRITER("error in the window", exc_type, exc, tb)
        self._queue_log(f"[INTERNAL ERROR] {exc_type.__name__}: {exc} (details in {ERROR_LOG})")

    def load_json(self, path, default):
        from tapik_bridge.config_store import load_config
        self._invalid_configs = getattr(self, "_invalid_configs", set())
        return load_config(path, default, self.log, lambda: self._invalid_configs.add(path))

    def save_json(self, path, data):
        if path in getattr(self, "_invalid_configs", set()) and os.path.exists(path):
            import shutil
            backup = path + ".invalid-" + str(time.time_ns())
            shutil.copy2(path, backup)
            self.log(f"[Config] Original invalid file preserved as {os.path.basename(backup)}")
            self._invalid_configs.discard(path)
        with open(path + ".tmp", "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        os.replace(path + ".tmp", path)

    def build_ui(self):
        build_shell(self, CLIENT_VERSION, is_admin())

    def _build_connection_tab(self):
        build_connection(self)

    def _on_route_mode(self, value):
        if getattr(self, "direct_smart_dns_running", False):
            self._cancel_direct_operation()
            messagebox.showinfo("Direct Smart DNS", "Direct operation is stopping. Retry settings after it has drained.")
            return
        mode = next((k for k, v in self.route_mode_names.items() if v == value), "full")
        self.settings["route_mode"] = mode
        self.save_json(SETTINGS_FILE, self.settings)
        if mode == "services":
            self.log("[Services] Mode: only the services chosen in the Services tab go through the VPN "
                     "(Tapik Bridge, VLESS/Trojan link, SOCKS5/HTTP in TUN mode).")
        else:
            self.log("[Services] Mode: everything goes through the VPN.")
        if self.is_connected or self.is_connecting:
            self.log("[Services] Reconnect to apply the new mode.")

    def _build_services_tab(self):
        frame = ctk.CTkScrollableFrame(self.tab_services)
        frame.pack(fill="both", expand=True, padx=6, pady=6)
        ctk.CTkLabel(
            frame, justify="left", anchor="w",
            text="In “Only selected services” mode just these go through the VPN; all other sites and apps\n"
                 "use your normal internet (faster, and they do not use the VPN account's traffic).",
        ).pack(fill="x", padx=10, pady=(8, 10))
        selected = set(self.settings.get("services", DEFAULT_SERVICES))
        self.service_vars = {}
        for key, group in SERVICE_GROUPS.items():
            var = ctk.BooleanVar(value=key in selected)
            ctk.CTkCheckBox(frame, text=group["title"], variable=var, command=self.save_services_settings).pack(
                anchor="w", padx=20, pady=4)
            self.service_vars[key] = var
        ctk.CTkLabel(frame, anchor="w", text="Other sites (one per line: domain like example.com, or an IP / CIDR):").pack(
            fill="x", padx=10, pady=(14, 2))
        self.txt_services_custom = ctk.CTkTextbox(frame, height=110)
        self.txt_services_custom.pack(fill="x", padx=10)
        self.txt_services_custom.insert("1.0", "\n".join(self.settings.get("services_custom", [])))
        ctk.CTkButton(frame, text="Save", width=100, command=self.save_services_settings).pack(anchor="w", padx=10, pady=8)
        ctk.CTkLabel(
            frame, justify="left", anchor="w", text_color="gray",
            text="Works with Tapik Bridge, VLESS/Trojan links and SOCKS5/HTTP profiles in TUN mode.\n"
                 "Kill Switch and Anti-Leak are not used in this mode.",
        ).pack(fill="x", padx=10, pady=(4, 10))

    def save_services_settings(self):
        if getattr(self, "direct_smart_dns_running", False):
            self._cancel_direct_operation()
            messagebox.showinfo("Direct Smart DNS", "Direct operation is stopping. Retry settings after it has drained.")
            return
        self.settings["services"] = [k for k, v in self.service_vars.items() if v.get()]
        good, bad = [], []
        for line in self.txt_services_custom.get("1.0", "end").splitlines():
            if not line.strip():
                continue
            entry = normalize_service_entry(line)
            (good if entry else bad).append(entry or line.strip())
        self.settings["services_custom"] = good
        self.save_json(SETTINGS_FILE, self.settings)
        self.txt_services_custom.delete("1.0", "end")
        self.txt_services_custom.insert("1.0", "\n".join(good))
        if bad:
            messagebox.showwarning("Services", "These lines are not a valid domain, IP or CIDR and were not saved:\n\n"
                                   + "\n".join(bad))

    def _build_log_tab(self):
        log_header = ctk.CTkFrame(self.tab_log, fg_color="transparent")
        log_header.pack(fill="x", pady=(2, 0))
        ctk.CTkLabel(log_header, text="Connection log", anchor="w").pack(side="left")
        ctk.CTkButton(
            log_header, text="Clear Log", width=75, height=22,
            fg_color="#555555", hover_color="#444444", command=self.clear_log
        ).pack(side="right", padx=(6, 0))
        self.btn_copy_log = ctk.CTkButton(
            log_header, text="Copy Log", width=80, height=22,
            fg_color="#2E86C1", hover_color="#1F618D", command=self.copy_log
        )
        self.btn_copy_log.pack(side="right")

        self.log_box = ctk.CTkTextbox(self.tab_log, height=220, state="disabled", font=("Consolas", 11))
        self.log_box.pack(fill="both", expand=True, pady=(4, 0))

    def _build_security_tab(self):
        frame = ctk.CTkScrollableFrame(self.tab_sec)
        frame.pack(fill="both", expand=True, padx=10, pady=10)

        self.ks_var = ctk.BooleanVar(value=self.settings.get("kill_switch", False))
        ctk.CTkSwitch(
            frame,
            text="Enable Strict Kill Switch (Locks non-VPN traffic right after connect)",
            variable=self.ks_var,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self.save_security_settings
        ).pack(anchor="w", padx=20, pady=(20, 8))

        ctk.CTkLabel(
            frame,
            text="Activates immediately once the VPN tunnel is up. If the VPN drops unexpectedly,\nWindows Firewall blocks all non-VPN traffic until you disconnect or restore.",
            text_color="gray", justify="left"
        ).pack(anchor="w", padx=45, pady=(0, 20))

        self.leak_var = ctk.BooleanVar(value=self.settings.get("anti_leak", True))
        ctk.CTkSwitch(
            frame,
            text="Anti-Leak · keep DNS inside the tunnel",
            variable=self.leak_var,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self.save_security_settings
        ).pack(anchor="w", padx=20, pady=(10, 8))

        ctk.CTkLabel(
            frame,
            text="Blocks DNS on physical adapters while keeping tunnel DNS available.\nYour existing DNS servers, adapter priorities and registry policies are preserved.",
            text_color="gray", justify="left"
        ).pack(anchor="w", padx=45, pady=(0, 25))

        self.quic_var = ctk.BooleanVar(value=self.settings.get("block_quic", True))
        ctk.CTkSwitch(
            frame,
            text="Save traffic: block QUIC / HTTP3 through Tapik Bridge (recommended)",
            variable=self.quic_var,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self.save_security_settings
        ).pack(anchor="w", padx=20, pady=(0, 8))
        ctk.CTkLabel(
            frame,
            text="Browsers then use normal HTTPS over TCP: less overhead and fewer retransmissions inside the tunnel.",
            text_color="gray", justify="left"
        ).pack(anchor="w", padx=45, pady=(0, 15))

        self.bypass_updates_var = ctk.BooleanVar(value=self.settings.get("bypass_updates", True))
        ctk.CTkSwitch(
            frame,
            text="Save traffic: Windows Update, Store, OneDrive and big game/browser downloads go direct",
            variable=self.bypass_updates_var,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self.save_security_settings
        ).pack(anchor="w", padx=20, pady=(0, 8))
        ctk.CTkLabel(
            frame,
            text="Background downloads of Windows are often gigabytes; they do not need to pass through the VPN.",
            text_color="gray", justify="left"
        ).pack(anchor="w", padx=45, pady=(0, 15))

        self.iran_direct_var = ctk.BooleanVar(value=self.settings.get("iran_direct", False))
        ctk.CTkSwitch(
            frame,
            text="Iran direct: domestic (Iranian) sites go direct, everything else through the VPN",
            variable=self.iran_direct_var,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self.save_security_settings
        ).pack(anchor="w", padx=20, pady=(0, 8))
        self.iran_direct_hint = ctk.CTkLabel(
            frame,
            text="Off by default. For full-system routing only. Your ISP sees (and may log) the domestic traffic.\n"
                 + self._region_status(),
            text_color="gray", justify="left"
        )
        self.iran_direct_hint.pack(anchor="w", padx=45, pady=(0, 15))

        btn_row = ctk.CTkFrame(frame, fg_color="transparent")
        btn_row.pack(fill="x", padx=20, pady=10)

        ctk.CTkButton(
            btn_row,
            text="Emergency Restore Firewall (Fix Internet)",
            fg_color="#C0392B", hover_color="#922B21",
            command=self.emergency_restore_firewall
        ).pack(side="left", padx=(0, 10))

        ctk.CTkButton(
            btn_row,
            text="Fix L2TP Error 809 (Registry)",
            fg_color="#34495E", hover_color="#2C3E50",
            command=self.fix_l2tp_error_809
        ).pack(side="left")

        ctk.CTkButton(
            btn_row,
            text="Network diagnostics (why can't I connect?)",
            fg_color="#1557BA", hover_color="#0F428C",
            command=self.run_doctor
        ).pack(side="left", padx=(10, 0))

        ctk.CTkButton(
            btn_row,
            text="Auto: test and connect with the best profile",
            fg_color="#079D89", hover_color="#067A6B",
            command=self.auto_connect
        ).pack(side="left", padx=(10, 0))

        ctk.CTkButton(
            btn_row,
            text="Clean network leftovers",
            fg_color="#7D3C98", hover_color="#633974",
            command=self.clean_network
        ).pack(side="left", padx=(10, 0))

        ctk.CTkButton(
            btn_row,
            text="Undo cleanup",
            width=110, fg_color="#566573", hover_color="#424949",
            command=self.undo_clean_network
        ).pack(side="left", padx=(10, 0))

        ctk.CTkButton(
            frame, text="Site / Config diagnostics (preview, probe, history)",
            fg_color="#1557BA", hover_color="#0F428C",
            command=self.open_target_diagnostics
        ).pack(anchor="w", padx=20, pady=(0, 8))

        ctk.CTkButton(
            frame, text="Emergency Connect (selected saved profile)",
            fg_color="#9B591C", hover_color="#784514",
            command=self.emergency_connect
        ).pack(anchor="w", padx=20, pady=(0, 5))
        ctk.CTkLabel(
            frame, text="One explicit connection attempt. Tor TUN or WireGuard only; no discovery or automatic fallback.",
            text_color="gray", justify="left"
        ).pack(anchor="w", padx=20, pady=(0, 12))

    def _build_split_tab(self):
        top = ctk.CTkFrame(self.tab_split)
        top.pack(fill="x", padx=10, pady=(10, 8))

        ctk.CTkLabel(top, text="Split Tunneling Mode:", font=ctk.CTkFont(weight="bold")).pack(side="left", padx=12, pady=10)
        self.split_mode_var = ctk.StringVar(value=self.settings.get("split_mode", "Off"))
        ctk.CTkOptionMenu(
            top,
            values=["Off", "Whitelist (Only Selected Apps)", "Blacklist (Exclude Selected Apps)"],
            variable=self.split_mode_var,
            width=260,
            command=lambda _: self.save_split_settings()
        ).pack(side="left", padx=10, pady=10)

        ctk.CTkLabel(
            self.tab_split,
            text="Note: Per-app Split Tunneling is natively enforced on Sing-box TUN / Proxy TUN / Sing-box JSON profiles.",
            text_color="#F39C12", font=ctk.CTkFont(size=11)
        ).pack(anchor="w", padx=15, pady=(0, 5))

        self.apps_scroll = ctk.CTkScrollableFrame(self.tab_split, height=260)
        self.apps_scroll.pack(fill="both", expand=True, padx=10, pady=5)

        btn_bar = ctk.CTkFrame(self.tab_split, fg_color="transparent")
        btn_bar.pack(fill="x", padx=10, pady=8)

        ctk.CTkButton(btn_bar, text="+ Add .exe File", command=self.add_split_app_file).pack(side="left", padx=(0, 8))
        ctk.CTkButton(btn_bar, text="Pick Running App", fg_color="#2E86C1", command=self.pick_running_app).pack(side="left", padx=8)
        ctk.CTkButton(btn_bar, text="Clear All", fg_color="#8B0000", hover_color="#A52A2A", command=self.clear_split_apps).pack(side="right")

    def save_security_settings(self):
        if getattr(self, "direct_smart_dns_running", False):
            self._cancel_direct_operation()
            messagebox.showinfo("Direct Smart DNS", "Direct operation is stopping. Retry settings after it has drained.")
            return
        self.settings["kill_switch"] = self.ks_var.get()
        self.settings["anti_leak"] = self.leak_var.get()
        self.settings["block_quic"] = self.quic_var.get()
        self.settings["bypass_updates"] = self.bypass_updates_var.get()
        if hasattr(self, "iran_direct_var"):
            self.settings["iran_direct"] = self.iran_direct_var.get()
        self.save_json(SETTINGS_FILE, self.settings)

    def save_split_settings(self):
        if getattr(self, "direct_smart_dns_running", False):
            self._cancel_direct_operation()
            messagebox.showinfo("Direct Smart DNS", "Direct operation is stopping. Retry settings after it has drained.")
            return
        self.settings["split_mode"] = self.split_mode_var.get()
        self.save_json(SETTINGS_FILE, self.settings)

    def refresh_split_apps_list(self):
        for w in self.apps_scroll.winfo_children():
            w.destroy()
        apps = self.settings.get("split_apps", [])
        if not apps:
            ctk.CTkLabel(self.apps_scroll, text="No applications added yet.", text_color="gray").pack(pady=20)
            return
        for app_name in apps:
            row = ctk.CTkFrame(self.apps_scroll)
            row.pack(fill="x", pady=3, padx=5)
            ctk.CTkLabel(row, text=app_name, anchor="w").pack(side="left", padx=10, pady=5)
            ctk.CTkButton(
                row, text="Remove", width=70, height=24, fg_color="#8B0000", hover_color="#A52A2A",
                command=lambda a=app_name: self.remove_split_app(a)
            ).pack(side="right", padx=8, pady=4)

    def add_split_app_file(self):
        path = filedialog.askopenfilename(filetypes=[("Windows Executable", "*.exe")])
        if path:
            exe_name = os.path.basename(path)
            if exe_name not in self.settings["split_apps"]:
                self.settings["split_apps"].append(exe_name)
                self.save_json(SETTINGS_FILE, self.settings)
                self.refresh_split_apps_list()

    def pick_running_app(self):
        res = run_hidden(["tasklist", "/FO", "CSV", "/NH"])
        names = set()
        for line in res.stdout.splitlines():
            parts = line.split(",")
            if parts:
                exe = parts[0].strip('"')
                if exe.lower().endswith(".exe"):
                    names.add(exe)
        sorted_names = sorted(names, key=str.lower)

        win = ctk.CTkToplevel(self)
        win.title("Select Running Application")
        win.geometry("360x450")
        win.grab_set()

        scroll = ctk.CTkScrollableFrame(win)
        scroll.pack(fill="both", expand=True, padx=10, pady=10)

        def choose(name):
            if name not in self.settings["split_apps"]:
                self.settings["split_apps"].append(name)
                self.save_json(SETTINGS_FILE, self.settings)
                self.refresh_split_apps_list()
            win.destroy()

        for n in sorted_names:
            ctk.CTkButton(scroll, text=n, anchor="w", fg_color="#2B2B2B", command=lambda x=n: choose(x)).pack(fill="x", pady=2)

    def remove_split_app(self, app_name):
        if app_name in self.settings["split_apps"]:
            self.settings["split_apps"].remove(app_name)
            self.save_json(SETTINGS_FILE, self.settings)
            self.refresh_split_apps_list()

    def clear_split_apps(self):
        self.settings["split_apps"] = []
        self.save_json(SETTINGS_FILE, self.settings)
        self.refresh_split_apps_list()

    _restore_lock = threading.RLock()

    def _restore_network(self):
        """Safe to call from the connection, cancel, disconnect and exit threads at the same time."""
        if getattr(self, "direct_smart_dns_running", False):
            return False
        with self._restore_lock:
            if getattr(self, "direct_smart_dns_running", False):
                return False
            return self._restore_network_locked()

    def _restore_network_locked(self):
        errors = []
        steps = [("Kill Switch", self.ks_manager.disable), ("Anti-Leak", self.leak_manager.disable_protection)]
        if self.active_proxy_mode == "system" or _PROXY_STATE.saved is not None:
            def restore_proxy():
                set_windows_system_proxy(False)
                self.active_proxy_mode = None
            steps.insert(0, ("Proxy", restore_proxy))
        for name, restore in steps:
            try:
                restore()
            except Exception as error:
                errors.append(name)
                self.log(f"[Recovery ERROR] {name}: {error}. Recovery data was kept; retry Emergency Restore.")
        return not errors

    def emergency_restore_firewall(self):
        if getattr(self, "direct_smart_dns_running", False):
            self._cancel_direct_operation()
            messagebox.showinfo("Direct Smart DNS", "Direct operation cancelled. Retry recovery only after it has drained.")
            return
        if not self._restore_network():
            messagebox.showerror("Recovery required", "Some settings could not be restored. See Activity and retry as Administrator.")
            return
        messagebox.showinfo("Restored", "قواعد حفاظتی این برنامه حذف و تنظیمات ذخیره‌شدهٔ فایروال و پراکسی بازیابی شدند.")

    def fix_l2tp_error_809(self):
        if getattr(self, "direct_smart_dns_running", False):
            messagebox.showinfo("Direct Smart DNS", "Wait for the HTTPS test to finish.")
            return
        if not is_admin():
            messagebox.showerror("Admin Required", "Please run via run.bat as Administrator.")
            return
        try:
            key_path = r"SYSTEM\CurrentControlSet\Services\PolicyAgent"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key, "AssumeUDPEncapsulationContextOnSendRule", 0, winreg.REG_DWORD, 2)
            self.log("[SUCCESS] L2TP NAT-T Registry fix applied! Please RESTART Windows.")
            messagebox.showinfo("Fix Applied", "تنظیمات رجیستری اعمال شد. لطفاً ویندوز را ریستارت کنید.")
        except Exception as e:
            messagebox.showerror("Error", f"Failed:\n{e}")

    def _queue_log(self, message):
        with self._log_lock:
            self._log_lines.append(f"{time.strftime('%H:%M:%S')} {message}")
            while len(self._log_lines) > LOG_MAX_LINES:
                self._log_lines.popleft()

    def log(self, message):
        """Thread-safe: lines are collected and written to the log box a few times per second."""
        self._queue_log(message)

    def _flush_log(self):
        with self._log_lock:
            if not self._log_lines:
                return
            lines = list(self._log_lines)
            self._log_lines.clear()
        box = self.log_box
        box.configure(state="normal")
        box.insert("end", "\n".join(lines) + "\n")
        total = int(box.index("end-1c").split(".")[0])
        if total > LOG_MAX_LINES:
            box.delete("1.0", f"{total - LOG_MAX_LINES}.0")
        box.see("end")
        box.configure(state="disabled")

    def copy_log(self):
        text = self.log_box.get("1.0", "end-1c")
        self.clipboard_clear()
        self.clipboard_append(text)
        self.update()
        self.btn_copy_log.configure(text="Copied!")
        self.after(1500, lambda: self.btn_copy_log.configure(text="Copy Log"))

    def clear_log(self):
        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.configure(state="disabled")

    def _show_public_ip(self, text):
        if getattr(self, "active_proxy_mode", None) != LOCAL_MODE and not getattr(self, "direct_smart_dns_running", False):
            self.lbl_ip.configure(text=text)

    def update_public_ip(self):
        if (getattr(self, "active_proxy_mode", None) == LOCAL_MODE or getattr(self, "direct_smart_dns_running", False)
                or getattr(self, "_public_ip_busy", False)):
            return
        self._public_ip_busy = True
        self.lbl_ip.configure(text="Public IP: Checking...")

        def _fetch():
            # تلاش اول: ipwho.is (با تایم‌اوت ۱۰ ثانیه)
            try:
                req = urllib.request.Request("https://ipwho.is/", headers={"User-Agent": "Mozilla/5.0"})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    data = json.loads(resp.read().decode())
                    if data.get("success", False):
                        ip = data.get("ip", "Unknown")
                        country = data.get("country", "Unknown")
                        cc = data.get("country_code", "")
                        isp = data.get("connection", {}).get("isp", "")
                        isp_short = (isp[:22] + "...") if len(isp) > 25 else isp
                        label = f"IP: {ip}  |  {country} ({cc})  |  {isp_short}"
                        self.after(0, lambda t=label: self._show_public_ip(t))
                        return
            except Exception:
                pass

            # تلاش دوم: ip-api.com (سبک و سریع روی HTTP)
            try:
                req = urllib.request.Request("http://ip-api.com/json/?fields=status,country,countryCode,isp,query", headers={"User-Agent": "Mozilla/5.0"})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    data = json.loads(resp.read().decode())
                    if data.get("status") == "success":
                        ip = data.get("query", "Unknown")
                        country = data.get("country", "Unknown")
                        cc = data.get("countryCode", "")
                        isp = data.get("isp", "")
                        isp_short = (isp[:22] + "...") if len(isp) > 25 else isp
                        label = f"IP: {ip}  |  {country} ({cc})  |  {isp_short}"
                        self.after(0, lambda t=label: self._show_public_ip(t))
                        return
            except Exception:
                pass

            # تلاش سوم: Cloudflare trace (فوق‌العاده سبک، بدون نیاز به TLS سنگین)
            try:
                req = urllib.request.Request("http://1.1.1.1/cdn-cgi/trace", headers={"User-Agent": "Mozilla/5.0"})
                with urllib.request.urlopen(req, timeout=8) as resp:
                    lines = dict(line.split("=", 1) for line in resp.read().decode().splitlines() if "=" in line)
                    ip = lines.get("ip", "Unknown")
                    loc = lines.get("loc", "")
                    self.after(0, lambda t=f"IP: {ip}  |  Country: {loc}": self._show_public_ip(t))
                    return
            except Exception:
                pass

            self.after(0, lambda: self._show_public_ip("Public IP: Offline / Blocked (Slow Tunnel)"))

        def work():
            try:
                _fetch()
            finally:
                self._public_ip_busy = False
        threading.Thread(target=work, daemon=True).start()

    def refresh_profile_list(self):
        for widget in self.profile_scroll.winfo_children():
            widget.destroy()
        for idx, prof in enumerate(self.profiles):
            btn_color = "#1557BA" if idx == self.selected_profile_idx else "#ECE7F2"
            ctk.CTkButton(
                self.profile_scroll, text=f"[{prof['protocol']}] {prof['name']}", anchor="w",
                fg_color=btn_color, text_color="#FFFFFF" if idx == self.selected_profile_idx else "#232A38",
                hover_color="#7597CC", height=44, corner_radius=12, command=lambda i=idx: self.select_profile(i)
            ).pack(fill="x", pady=3)

    def select_profile(self, idx):
        if self.is_connected or self.is_connecting or getattr(self, "direct_smart_dns_running", False):
            messagebox.showwarning("Busy", "Disconnect or cancel before switching profiles.")
            return
        self.selected_profile_idx = idx
        prof = self.profiles[idx]
        self.lbl_selected.configure(text=prof["name"])
        proto = prof["protocol"]
        if proto == "Tor Network":
            mode = "TUN" if prof.get("use_tun", True) else "System HTTP:18080"
            has_br = " + Bridges" if prof.get("tor_bridges", "").strip() else ""
            detail = f"Tor SOCKS5 127.0.0.1:9050 ({mode}{has_br})"
        elif proto == "OpenVPN":
            detail = prof.get("ovpn_path", "")
        elif proto == "VLESS / Trojan Link":
            lnk = prof.get("proxy_link", "")
            detail = (lnk[:42] + "...") if len(lnk) > 45 else lnk
        elif proto == "Sing-box JSON":
            detail = prof.get("singbox_path", "")
        elif proto == "WireGuard":
            detail = f"{prof.get('server', '')} (WireGuard, TUN)"
        elif proto in ("SOCKS5", "HTTP Proxy"):
            mode = "TUN" if prof.get("use_tun", True) else "System Proxy"
            detail = f"{prof.get('server', '')}:{prof.get('port', '')} ({mode})"
        elif proto == RUNTIME_PROFILE:
            detail = f"Existing 127.0.0.1:{prof.get('runtime_port', '?')} | authenticated app-only TCP SOCKS5 (not VPN)"
        elif proto in DIRECT_PROFILE_TYPES:
            from tapik_bridge.windows_direct_smartdns import provider_label
            detail = provider_label(prof) + (" | local SOCKS app proxy, TCP 443, not VPN" if proto == DIRECT_PROXY_PROFILE else " | آزمایش تکی HTTPS، نه VPN")
        elif proto == "Tapik Bridge":
            mode = "TUN" if prof.get("use_tun", True) else "System Proxy"
            tls = "TLS" if prof.get("bridge_tls", True) else "no TLS"
            transport = {"vless": "VLESS", "trojan": "Trojan", "wireguard": "WireGuard"}.get(prof.get("bridge_transport"), "Tapik")
            detail = f"{prof.get('username', '')}@{prof.get('server', '')}:{prof.get('port', '')} ({transport}, {tls}, {mode})"
        else:
            detail = prof.get("server", "")
        if proto == "Tapik Bridge" or has_named_egress(prof):
            detail += "\n" + named_egress_preview(prof)
        self.lbl_details.configure(text=f"Protocol: {proto}  |  Target: {detail}")
        self.lbl_connection_hint.configure(text="Start local SOCKS (not VPN)" if proto in (DIRECT_PROXY_PROFILE, RUNTIME_PROFILE) else "Single HTTPS test (not VPN)" if proto == DIRECT_SMART_DNS_PROFILE else "Tap to connect")
        self.refresh_profile_list()

    def edit_selected_profile(self):
        if self.selected_profile_idx is None:
            messagebox.showinfo("Info", "Select a profile to edit.")
            return
        if self.is_connected or self.is_connecting:
            messagebox.showwarning("Busy", "Disconnect first.")
            return
        self.open_profile_window(edit_idx=self.selected_profile_idx)

    def delete_selected_profile(self):
        if self.selected_profile_idx is None:
            return
        if self.is_connected or self.is_connecting or getattr(self, "direct_smart_dns_running", False):
            messagebox.showwarning("Busy", "Disconnect first.")
            return
        del self.profiles[self.selected_profile_idx]
        self.selected_profile_idx = None
        self.save_json(PROFILES_FILE, self.profiles)
        self.lbl_selected.configure(text="Ready when you are")
        self.lbl_details.configure(text="Select a profile from the left or add a new one.")
        self.refresh_profile_list()

    def open_profile_window(self, edit_idx=None):
        if getattr(self, "direct_smart_dns_running", False):
            return
        is_edit = edit_idx is not None
        existing = self.profiles[edit_idx] if is_edit else {}

        win = ctk.CTkToplevel(self)
        win.title("Edit VPN Profile" if is_edit else "Add New VPN Profile")
        win.geometry("480x730")
        win.grab_set()

        ctk.CTkLabel(win, text="Profile Name:").pack(anchor="w", padx=20, pady=(15, 2))
        ent_name = ctk.CTkEntry(win, placeholder_text="e.g. Germany SSTP / Proxy")
        ent_name.pack(fill="x", padx=20)
        if is_edit:
            ent_name.insert(0, existing.get("name", ""))

        ctk.CTkLabel(win, text="Protocol:").pack(anchor="w", padx=20, pady=(10, 2))
        proto_var = ctk.StringVar(value=existing.get("protocol", "SSTP"))
        protocols = ["Tapik Bridge", DIRECT_PROXY_PROFILE, DIRECT_SMART_DNS_PROFILE, RUNTIME_PROFILE, "Tor Network", "VLESS / Trojan Link", "WireGuard", "SSTP", "L2TP", "PPTP", "OpenVPN", "SOCKS5", "HTTP Proxy", "Sing-box JSON"]
        ctk.CTkOptionMenu(win, values=protocols, variable=proto_var).pack(fill="x", padx=20)

        fields_frame = ctk.CTkScrollableFrame(win, fg_color="transparent")
        fields_frame.pack(fill="both", expand=True, padx=20, pady=10)
        ent_runtime_port = ctk.CTkEntry(fields_frame, placeholder_text="Existing SOCKS5 port on 127.0.0.1")
        ent_runtime_port.insert(0, str(existing.get("runtime_port", "")))
        runtime_hint = ctk.CTkLabel(fields_frame, wraplength=370, justify="left", text="Run and authorize your own SOCKS5 runtime separately (no-auth localhost only). Tapik opens a different authenticated local listener. Selected apps only; not a VPN, no system settings changed. The runtime controls remote DNS, route and visibility.")

        ent_server = ctk.CTkEntry(fields_frame, placeholder_text="Server IP or Domain")
        ent_port = ctk.CTkEntry(fields_frame, placeholder_text="Port (e.g. 1080 or 8080)")
        ent_user = ctk.CTkEntry(fields_frame, placeholder_text="Username (Optional for OpenVPN/Proxy)")
        ent_pass = ctk.CTkEntry(fields_frame, placeholder_text="Password", show="*")
        ent_psk = ctk.CTkEntry(fields_frame, placeholder_text="Pre-Shared Key (PSK)")

        ent_bridge_domain = ctk.CTkEntry(fields_frame, placeholder_text="Domain (optional: CDN or real certificate)")
        ent_bridge_sni = ctk.CTkEntry(fields_frame, placeholder_text="SNI (optional, self-signed server: name shown to the network, e.g. a site that is not filtered)")
        ent_bridge_path = ctk.CTkEntry(fields_frame, placeholder_text="Path (optional, e.g. /ws)")
        transport_names = {"tapik": "Tapik (recommended)", "vless": "VLESS (sing-box)", "trojan": "Trojan (sing-box)",
                           "wireguard": "WireGuard (UDP, sing-box)"}
        bridge_transport_var = ctk.StringVar(value=transport_names.get(existing.get("bridge_transport", "tapik"), transport_names["tapik"]))
        row_transport = ctk.CTkFrame(fields_frame, fg_color="transparent")
        ctk.CTkLabel(row_transport, text="Transport:").pack(side="left", padx=(0, 8))
        ctk.CTkOptionMenu(row_transport, values=list(transport_names.values()), variable=bridge_transport_var).pack(side="left", fill="x", expand=True)
        fragment_names = {"": "Off (normal)", "split_2b": "split_2b", "split_5b": "split_5b",
                          "split_midsni": "split_midsni", "rec_split_2": "rec_split_2", "rec_split_5": "rec_split_5"}
        bridge_fragment_var = ctk.StringVar(value=fragment_names.get(existing.get("bridge_fragment", ""), fragment_names[""]))
        row_fragment = ctk.CTkFrame(fields_frame, fg_color="transparent")
        ctk.CTkLabel(row_fragment, text="Split ClientHello (experimental, Tapik transport):").pack(side="left", padx=(0, 8))
        ctk.CTkOptionMenu(row_fragment, values=list(fragment_names.values()), variable=bridge_fragment_var).pack(side="left")
        bridge_mode_var = ctk.StringVar(value=MODE_LABELS[profile_mode(existing)])
        row_dns = ctk.CTkFrame(fields_frame, fg_color="transparent")
        ctk.CTkLabel(row_dns, text="Bridge routing / مسیر بریج:").pack(anchor="w")
        ctk.CTkOptionMenu(row_dns, values=[label for key, label in MODE_LABELS.items() if key != "invalid"],
                          variable=bridge_mode_var).pack(fill="x")
        lbl_direct_dns = ctk.CTkLabel(fields_frame,
            text="Bridge Smart DNS uses the operator's configured provider (e.g. Shecan). "
                 "Choose a separate Direct Smart DNS profile: local authenticated SOCKS app proxy or HTTPS test. No standalone VPN/OS DNS mode.",
            text_color="gray", wraplength=370, justify="left")
        ent_egress = ctk.CTkEntry(fields_frame, placeholder_text="Exact operator-approved upstream name (not URL)")
        if isinstance(existing.get(PROFILE_KEY), str):
            ent_egress.insert(0, existing[PROFILE_KEY])
        lbl_egress = ctk.CTkLabel(fields_frame,
            text="Named upstream: turn TUN off. Opens only a local SOCKS listener; "
                 "numeric/domain scope is negotiated with the Bridge. No whole-device routing.",
            text_color="gray", wraplength=370, justify="left")
        bridge_tls_var = ctk.BooleanVar(value=existing.get("bridge_tls", True))
        chk_bridge_tls = ctk.CTkCheckBox(fields_frame, text="TLS (turn off only if the bridge server has tls: false)", variable=bridge_tls_var)
        if is_edit:
            ent_bridge_domain.insert(0, existing.get("bridge_domain", ""))
            ent_bridge_sni.insert(0, existing.get("bridge_sni", ""))
            ent_bridge_path.insert(0, existing.get("bridge_path", ""))

        from tapik_bridge.windows_direct_smartdns import profile_settings
        direct_cfg = existing.get("direct_smart_dns", {})
        if not isinstance(direct_cfg, dict):
            direct_cfg = {}
        direct_note = ctk.CTkLabel(fields_frame, wraplength=370, justify="right",
            text="DNS هوشمند مستقیم (بدون بریج): SOCKS محلی برای برنامه‌های منتخب روی TCP 443، یا یک آزمایش HTTPS. VPN یا DNS سراسری نیست؛ IP اصلی شما قابل مشاهده است.")
        ent_direct_provider = ctk.CTkEntry(fields_frame, placeholder_text="Provider label (e.g. شکن, only if authorized)")
        ent_direct_domains = ctk.CTkEntry(fields_frame, placeholder_text="Approved domain suffixes, comma separated")
        ent_direct_servers = ctk.CTkEntry(fields_frame, placeholder_text="Approved public resolver IPs, comma separated")
        ent_direct_provider.insert(0, str(existing.get("direct_smart_dns_provider") or ""))
        if isinstance(direct_cfg.get("domains"), list):
            ent_direct_domains.insert(0, ", ".join(str(v) for v in direct_cfg["domains"]))
        if isinstance(direct_cfg.get("servers"), list):
            ent_direct_servers.insert(0, ", ".join(str(v) for v in direct_cfg["servers"]))
        direct_dns_transport = ctk.StringVar(value=direct_cfg.get("transport", "tcp"))
        direct_transport_menu = ctk.CTkOptionMenu(fields_frame, values=["tcp", "udp"], variable=direct_dns_transport)
        direct_authorized = ctk.BooleanVar(value=direct_cfg.get("direct_provider_authorized") is True)
        direct_ack = ctk.BooleanVar(value=direct_cfg.get("source_ip_visible_acknowledged") is True)
        direct_auth_check = ctk.CTkCheckBox(fields_frame, text="مجوز مستقل ارائه‌دهنده برای IP مستقیم خودم دارم", variable=direct_authorized)
        direct_ack_check = ctk.CTkCheckBox(fields_frame, text="می‌دانم VPN نیست و IP من قابل مشاهده است", variable=direct_ack)

        use_tun_var = ctk.BooleanVar(value=existing.get("use_tun", True))
        chk_tun = ctk.CTkCheckBox(fields_frame, text="TUN Mode via Sing-box (Full System + Split Tunnel)", variable=use_tun_var)

        lbl_tor_hint = ctk.CTkLabel(
            fields_frame,
            text="اتصال Tor: پل‌ها را وارد کنید؛ برای Snowflake فایل lyrebird.exe را در bin قرار دهید.",
            text_color="gray",
            wraplength=370,
            justify="right",
        )
        txt_bridges = ctk.CTkTextbox(fields_frame, height=85)
        if is_edit and existing.get("tor_bridges"):
            txt_bridges.insert("1.0", existing.get("tor_bridges", ""))

        proxy_link_var = ctk.StringVar(value=existing.get("proxy_link", ""))
        lbl_link_hint = ctk.CTkLabel(
            fields_frame,
            text="لینک کامل را پیست کنید: vless, vmess, trojan, ss, hysteria2, tuic, socks, http (TLS، Reality، WS، gRPC):",
            text_color="gray",
            wraplength=370,
            justify="right",
        )
        ent_link = ctk.CTkEntry(fields_frame, placeholder_text="vless:// vmess:// trojan:// ss:// hysteria2:// tuic:// ...")
        if is_edit and existing.get("proxy_link"):
            ent_link.insert(0, existing.get("proxy_link", ""))

        def paste_from_clipboard():
            try:
                clip = self.clipboard_get().strip()
                if clip:
                    ent_link.delete(0, "end")
                    ent_link.insert(0, clip)
            except Exception:
                pass

        btn_paste_link = ctk.CTkButton(
            fields_frame, text="Paste Link from Clipboard", fg_color="#2E86C1", command=paste_from_clipboard
        )

        lbl_wg_hint = ctk.CTkLabel(
            fields_frame, text="WireGuard config (.conf) - paste it or import the file:", text_color="gray",
            wraplength=370, justify="left")
        txt_wg = ctk.CTkTextbox(fields_frame, height=220, font=("Consolas", 11))
        if existing.get("wg_conf"):
            txt_wg.insert("1.0", existing.get("wg_conf", ""))

        def import_wg_conf():
            path = filedialog.askopenfilename(filetypes=[("WireGuard", "*.conf"), ("All files", "*.*")])
            if not path:
                return
            try:
                with open(path, "r", encoding="utf-8-sig") as f:
                    text = f.read()
            except OSError as error:
                messagebox.showerror("WireGuard", str(error))
                return
            txt_wg.delete("1.0", "end")
            txt_wg.insert("1.0", text)
            if not ent_name.get().strip():
                ent_name.insert(0, os.path.splitext(os.path.basename(path))[0])

        btn_wg_import = ctk.CTkButton(fields_frame, text="Import .conf File", fg_color="#2E86C1", command=import_wg_conf)

        ovpn_path_var = ctk.StringVar(value=existing.get("ovpn_path", ""))
        singbox_path_var = ctk.StringVar(value=existing.get("singbox_path", ""))

        if is_edit:
            ent_server.insert(0, existing.get("server", ""))
            ent_port.insert(0, str(existing.get("port", "")))
            ent_user.insert(0, existing.get("username", ""))
            ent_pass.insert(0, existing.get("password", ""))
            ent_psk.insert(0, existing.get("psk", ""))

        btn_browse_ovpn = ctk.CTkButton(
            fields_frame, text="Choose .ovpn File",
            command=lambda: ovpn_path_var.set(filedialog.askopenfilename(filetypes=[("OpenVPN", "*.ovpn")]) or ovpn_path_var.get())
        )
        lbl_ovpn = ctk.CTkLabel(fields_frame, textvariable=ovpn_path_var, wraplength=360, text_color="gray")

        btn_browse_sb = ctk.CTkButton(
            fields_frame, text="Choose Sing-box .json File",
            command=lambda: singbox_path_var.set(filedialog.askopenfilename(filetypes=[("Sing-box JSON", "*.json")]) or singbox_path_var.get())
        )
        lbl_sb = ctk.CTkLabel(fields_frame, textvariable=singbox_path_var, wraplength=360, text_color="gray")

        def render_fields(*_):
            for w in fields_frame.winfo_children():
                w.pack_forget()
            p = proto_var.get()
            if p in ("L2TP", "PPTP", "SSTP"):
                ent_server.pack(fill="x", pady=5)
                ent_user.pack(fill="x", pady=5)
                ent_pass.pack(fill="x", pady=5)
                if p == "L2TP":
                    ent_psk.pack(fill="x", pady=5)
            elif p == "OpenVPN":
                btn_browse_ovpn.pack(fill="x", pady=5)
                lbl_ovpn.pack(fill="x", pady=2)
                ent_user.pack(fill="x", pady=5)
                ent_pass.pack(fill="x", pady=5)
            elif p in ("SOCKS5", "HTTP Proxy"):
                ent_server.pack(fill="x", pady=5)
                ent_port.pack(fill="x", pady=5)
                ent_user.pack(fill="x", pady=5)
                ent_pass.pack(fill="x", pady=5)
                chk_tun.pack(anchor="w", pady=8)
            elif p == "Tapik Bridge":
                ent_server.pack(fill="x", pady=5)
                ent_port.pack(fill="x", pady=5)
                ent_user.pack(fill="x", pady=5)
                ent_pass.pack(fill="x", pady=5)
                ent_bridge_domain.pack(fill="x", pady=5)
                ent_bridge_sni.pack(fill="x", pady=5)
                ent_bridge_path.pack(fill="x", pady=5)
                row_transport.pack(fill="x", pady=5)
                row_fragment.pack(fill="x", pady=5)
                row_dns.pack(fill="x", pady=5)
                lbl_direct_dns.pack(fill="x", pady=2)
                if bridge_mode_var.get() in (MODE_LABELS["named"], MODE_LABELS["invalid"]):
                    ent_egress.pack(fill="x", pady=5)
                    lbl_egress.pack(fill="x", pady=2)
                chk_bridge_tls.pack(anchor="w", pady=6)
                chk_tun.pack(anchor="w", pady=6)
            elif p == RUNTIME_PROFILE:
                runtime_hint.pack(fill="x", pady=6)
                ent_runtime_port.pack(fill="x", pady=6)
            elif p in DIRECT_PROFILE_TYPES:
                for widget in (direct_note, ent_direct_provider, ent_direct_domains, ent_direct_servers,
                               direct_transport_menu, direct_auth_check, direct_ack_check):
                    widget.pack(fill="x", pady=6)
            elif p == "Tor Network":
                lbl_tor_hint.pack(anchor="e", fill="x", pady=(4, 2))
                txt_bridges.pack(fill="x", pady=5)
                chk_tun.pack(anchor="w", pady=6)
            elif p == "VLESS / Trojan Link":
                lbl_link_hint.pack(anchor="e", fill="x", pady=(4, 2))
                ent_link.pack(fill="x", pady=5)
                btn_paste_link.pack(fill="x", pady=5)
            elif p == "WireGuard":
                lbl_wg_hint.pack(anchor="w", fill="x", pady=(4, 2))
                txt_wg.pack(fill="both", expand=True, pady=5)
                btn_wg_import.pack(fill="x", pady=5)
            elif p == "Sing-box JSON":
                btn_browse_sb.pack(fill="x", pady=5)
                lbl_sb.pack(fill="x", pady=2)

        proto_var.trace_add("write", render_fields)
        bridge_mode_var.trace_add("write", render_fields)
        render_fields()

        def save():
            if getattr(self, "direct_smart_dns_running", False):
                messagebox.showinfo("Direct Smart DNS", "Stop the current direct operation before saving a profile.")
                return
            name = ent_name.get().strip()
            proto = proto_var.get()
            if not name:
                messagebox.showerror("Error", "Profile name is required.")
                return
            link_val = ent_link.get().strip()
            parsed_server = ent_server.get().strip()
            wg_conf_val = txt_wg.get("1.0", "end").strip()
            if proto == "WireGuard":
                try:
                    ep = parse_wireguard_conf(wg_conf_val, tag="proxy")
                    parsed_server = (wireguard_peer_hosts(ep) or [""])[0]
                except (LinkError, ValueError) as ex:
                    messagebox.showerror("WireGuard", "This WireGuard config cannot be used:\n" + str(ex))
                    return
            if proto == "VLESS / Trojan Link":
                if not link_val:
                    messagebox.showerror("Error", "لینک را وارد کنید (vless, vmess, trojan, ss, hysteria2, tuic, ...).")
                    return
                try:
                    ob_test = parse_proxy_link(link_val)
                    parsed_server = ob_test.get("server", "")
                except Exception as ex:
                    messagebox.showerror("Invalid Link", "خطا در تحلیل لینک:\n" + str(ex))
                    return

            tor_bridges_val = txt_bridges.get("1.0", "end").strip()
            prof = {
                "name": name, "protocol": proto,
                "server": "127.0.0.1" if proto == "Tor Network" else parsed_server,
                "port": "9050" if proto == "Tor Network" else ent_port.get().strip(),
                "username": ent_user.get().strip(), "password": ent_pass.get().strip(),
                "psk": ent_psk.get().strip(), "use_tun": use_tun_var.get(),
                "tor_bridges": tor_bridges_val,
                "proxy_link": link_val,
                "wg_conf": wg_conf_val if proto == "WireGuard" else "",
                "ovpn_path": ovpn_path_var.get().strip(), "singbox_path": singbox_path_var.get().strip(),
                "bridge_domain": ent_bridge_domain.get().strip(), "bridge_path": ent_bridge_path.get().strip(),
                "bridge_sni": ent_bridge_sni.get().strip(),
                "bridge_tls": bridge_tls_var.get(),
                "bridge_transport": next((k for k, v in transport_names.items() if v == bridge_transport_var.get()), "tapik"),
                "bridge_fragment": next((k for k, v in fragment_names.items() if v == bridge_fragment_var.get()), ""),
                "bridge_smart_dns": "inherit",
            }
            if proto == RUNTIME_PROFILE:
                try:
                    prof = runtime_profile(name, ent_runtime_port.get().strip())
                except ValueError as error:
                    messagebox.showerror("Local SOCKS runtime", str(error))
                    return
            elif proto in DIRECT_PROFILE_TYPES:
                try:
                    item = profile_settings(
                        [v.strip() for v in ent_direct_domains.get().split(",")],
                        [v.strip() for v in ent_direct_servers.get().split(",")],
                        direct_dns_transport.get(), direct_authorized.get(), direct_ack.get())
                except ValueError as error:
                    messagebox.showerror("Direct Smart DNS", str(error))
                    return
                # Never carry over hidden Bridge credentials/configuration into the independent profile.
                prof = {"name": name, "protocol": proto,
                        "direct_smart_dns": item, "direct_smart_dns_provider": ent_direct_provider.get().strip()[:64]}
            elif proto == "Tapik Bridge":
                mode = next((k for k, v in MODE_LABELS.items() if v == bridge_mode_var.get()), "invalid")
                try:
                    if mode == "service" and SERVICE_KEY in existing:
                        prof[SERVICE_KEY] = existing[SERVICE_KEY]
                        prof["bridge_service_udp"] = existing.get("bridge_service_udp",False)
                    prof = save_profile_mode(prof, mode, ent_egress.get())
                except ValueError as error:
                    messagebox.showerror("Bridge routing", str(error))
                    return
            else:
                prof[PROFILE_KEY] = ""
            if proto in ("L2TP", "PPTP", "SSTP") and not prof["server"]:
                messagebox.showerror("Error", "Server address is required.")
                return
            if proto in ("SOCKS5", "HTTP Proxy") and (not prof["server"] or not prof["port"].isdigit()):
                messagebox.showerror("Error", "Valid Server and numeric Port are required.")
                return
            if proto == "Tapik Bridge" and (
                not prof["server"] or not prof["port"].isdigit() or not prof["username"] or not prof["password"]
            ):
                messagebox.showerror("Error", "Server, numeric Port, Username and Password are required.")
                return
            if proto == "Tapik Bridge" and prof["bridge_smart_dns"] != "inherit" and (
                    prof["bridge_transport"] != "tapik" or not prof["bridge_tls"]):
                messagebox.showerror("Smart DNS", "Explicit Smart DNS selection requires Tapik transport and TLS.")
                return
            if proto == "OpenVPN" and not prof["ovpn_path"]:
                messagebox.showerror("Error", "Please select an .ovpn file.")
                return
            if proto == "Sing-box JSON" and not prof["singbox_path"]:
                messagebox.showerror("Error", "Please select a Sing-box .json file.")
                return

            if is_edit:
                self.profiles[edit_idx] = prof
                self.select_profile(edit_idx)
            else:
                self.profiles.append(prof)
            self.save_json(PROFILES_FILE, self.profiles)
            self.refresh_profile_list()
            win.destroy()

        ctk.CTkButton(win, text="Save Changes" if is_edit else "Save Profile", command=save).pack(pady=15, padx=20, fill="x")

    def _emergency_refusal(self, prof):
        if has_named_egress(prof):
            return "Named egress requires a deliberate local SOCKS connection, not Emergency Connect."
        from tapik_bridge.emergency_connect import refusal_reason
        locked = (self.ks_manager.active or
                  getattr(self.ks_manager.policy, "saved", None) is not None or
                  getattr(self.ks_manager.policy, "error", None) or
                  self.leak_manager.active or
                  getattr(_PROXY_STATE, "saved", None) is not None or
                  getattr(_PROXY_STATE, "error", None))
        runtime = self._find_exe("sing-box.exe")
        if prof.get("protocol") == "Tor Network":
            runtime = runtime and self._find_exe("tor.exe", [
                os.path.join(os.getcwd(), "bin", "Tor", "tor.exe"),
                r"C:\\Program Files\\Tor Browser\\Browser\\TorBrowser\\Tor\\tor.exe",
            ])
        return refusal_reason(prof, self.settings, locked=bool(locked),
                              admin=is_admin(), runtime_ready=bool(runtime))

    def emergency_connect(self):
        """Explicitly authorize one attempt with an existing selected profile."""
        if (self.is_connected or self.is_connecting or self.is_disconnecting or
                getattr(self, "doctor_running", False)):
            messagebox.showinfo("Emergency Connect", "Disconnect or wait for the current operation first.")
            return
        idx = self.selected_profile_idx
        if idx is None or not 0 <= idx < len(self.profiles):
            messagebox.showinfo("Emergency Connect", "Select an existing Tor TUN or WireGuard profile.")
            return
        prof = dict(self.profiles[idx])
        reason = self._emergency_refusal(prof)
        if reason:
            messagebox.showinfo("Emergency Connect", reason)
            return
        if not messagebox.askyesno(
                "Emergency Connect",
                f"Connect once using the selected profile '{prof['name']}' ({prof['protocol']})?\n\n"
                "This is your saved profile, not a verified public provider. No other profile or direct "
                "internet fallback will be tried. Existing tunnel startup behavior applies: the Kill Switch "
                "activates only after connection. A failed first attempt does not establish protection."):
            return
        self.toggle_connection(emergency_profile=(idx, prof))

    def _direct_test_idle(self, reserved=False):
        """Conservative local state check; unknown or recovery markers deny a direct test."""
        try:
            if any(getattr(self, field, None) is not False for field in
                   ("is_connected", "is_connecting", "is_disconnecting", "quitting")):
                return False
            if bool(getattr(self, "direct_smart_dns_running", False)) != reserved:
                return False
            if (getattr(self, "_update_busy", False) or getattr(self, "_bridge_update_busy", False)
                    or getattr(self, "_public_ip_busy", False)):
                return False
            if getattr(self, "direct_smart_dns_cancelled", False) and reserved:
                return False
            if getattr(self, "doctor_running", False) or getattr(self, "target_diagnostics_running", False):
                return False
            if (getattr(self, "active_proxy_mode", None) is not None
                    or getattr(self, "bridge_client", None) is not None or getattr(self, "fakeip_used", False)):
                return False
            worker = getattr(self, "connection_worker", None)
            if worker is not None and worker.is_alive():
                return False
            for field in ("active_process", "setup_process", "tor_process"):
                proc = getattr(self, field, None)
                if proc is not None and proc.poll() is None:
                    return False
            if self.ks_manager.active is not False or self.leak_manager.active is not False:
                return False
            if self.settings.get("kill_switch", False) is not False:
                return False
            for marker in (self.ks_manager.policy, _PROXY_STATE):
                if marker.saved is not None or marker.error or not marker.path or os.path.exists(marker.path):
                    return False
            recovery = self.leak_manager.recovery_path
            if not recovery or os.path.exists(recovery):
                return False
            return True
        except Exception:
            return False

    def open_direct_smart_dns_test(self, prof):
        """Manual, one-shot HEAD only. Never calls _connect_vpn or changes system networking."""
        import asyncio
        from tapik_bridge.windows_direct_smartdns import (
            WindowsDirectTest, provider_label, profile_config, preview_domain, windows_network_clear)
        if not self._direct_test_idle():
            messagebox.showinfo("Direct Smart DNS", "آزمایش رد شد: وضعیت VPN، Kill Switch یا حفاظت شبکه فعال یا نامشخص است.")
            return
        try:
            profile_config(prof)
        except ValueError as error:
            messagebox.showerror("Direct Smart DNS", str(error))
            return
        domain = ctk.CTkInputDialog(title=provider_label(prof),
            text="نام دامنه را از فهرست مجاز وارد کنید؛ تنها یک درخواست HEAD / با TLS:").get_input()
        if domain is None:
            return
        try:
            host = preview_domain(prof, domain.strip())
        except ValueError as error:
            messagebox.showerror("Direct Smart DNS", str(error))
            return
        if not messagebox.askyesno(provider_label(prof),
                f"فقط یک آزمایش HTTPS برای {host} انجام شود؟\n\n"
                "این گزینه VPN یا پراکسی نیست؛ IP اصلی شما برای شبکه و ارائه‌دهنده قابل مشاهده است. "
                "تأیید می‌کنم هیچ VPN یا حفاظت فعال دیگری ندارم، مجوز مستقل سرویس برای IP فعلی همین دستگاه را دارم "
                "و می‌دانم بررسی محلی به‌تنهایی IP خروجی یا همه VPNهای شخص ثالث را اثبات نمی‌کند."):
            return
        if not self._direct_test_idle():
            messagebox.showinfo("Direct Smart DNS", "وضعیت اتصال تغییر کرده است؛ آزمایش انجام نشد.")
            return
        self.direct_smart_dns_cancelled = False
        self.direct_smart_dns_running = True
        self.lbl_status.configure(text="HTTPS TEST (NOT VPN)", text_color="#F39C12")
        self.lbl_connection_hint.configure(text="Single test in progress")
        self.btn_connect.configure(state="disabled")

        def work():
            success = False
            summary = "Direct HTTPS test refused."
            # Serialize with network restoration/cleanup. Never wait for a
            # busy lock or remove existing protection.
            acquired = self._restore_lock.acquire(blocking=False)
            try:
                if not acquired:
                    raise ValueError("Network recovery is busy; no direct request sent.")
                probe = WindowsDirectTest(prof, app_idle=lambda: self._direct_test_idle(reserved=True),
                                          os_clear=windows_network_clear, confirmed_this_attempt=True)
                result = asyncio.run(probe.test_once(host))
                summary = f"{host}: verified HTTPS, HTTP {result.status}; not a VPN connection."
                success = True
            except Exception as error:
                summary = str(error) if isinstance(error, ValueError) else "Direct HTTPS test failed; no fallback."
            finally:
                if acquired:
                    self._restore_lock.release()

            def finish():
                self.direct_smart_dns_running = False
                self.direct_smart_dns_cancelled = False
                self.lbl_status.configure(text="TEST DONE (NOT VPN)" if success else "TEST REFUSED / FAILED",
                                          text_color="#2E8B57" if success else "#E74C3C")
                self.lbl_connection_hint.configure(text="Single HTTPS test (not VPN)")
                self.btn_connect.configure(state="normal")
                self.log("[Direct Smart DNS test] " + summary)
                if not self.quitting:
                    messagebox.showinfo("Direct Smart DNS test", summary)
            self.after(0, finish)
        threading.Thread(target=work, daemon=True).start()

    def _cancel_direct_operation(self):
        self.direct_smart_dns_cancelled = True
        session = getattr(self, "direct_proxy_session", None)
        if session is not None:
            session.cancel()
            def hide():
                if getattr(self, "direct_proxy_session", None) is session:
                    win = getattr(self, "direct_proxy_window", None)
                    self.direct_proxy_window = None
                    if win is not None and win.winfo_exists():
                        win.destroy()
            self.after(0, hide)

    def _direct_profile_current(self, index, snapshot):
        try:
            return (type(index) is int and 0 <= index < len(self.profiles)
                    and self.selected_profile_idx == index and self.profiles[index] == snapshot)
        except (IndexError, TypeError, AttributeError):
            return False

    def open_direct_smart_dns_proxy(self, prof):
        """Manual standalone app listener, with a separate drained lifecycle."""
        import asyncio
        import copy
        from tapik_bridge.windows_direct_smartdns import provider_label, windows_network_clear
        index = self.selected_profile_idx
        snapshot = copy.deepcopy(prof)
        if not self._direct_test_idle() or not self._direct_profile_current(index, snapshot):
            messagebox.showinfo("Direct Smart DNS", "Wait until all VPN/protection/diagnostic/update operations are idle.")
            return
        worker = getattr(self, "direct_proxy_worker", None)
        if worker is not None and worker.is_alive():
            return
        try:
            proxy_profile_config(snapshot)
        except ValueError as error:
            messagebox.showerror("Direct Smart DNS", str(error))
            return
        if not messagebox.askyesno(provider_label(snapshot),
                "Start an authenticated LOCAL SOCKS5 application proxy (TCP 443, approved domain names only)?\n\n"
                "No Bridge, VPN, system proxy or system DNS changes. Other traffic keeps its existing path; "
                "your direct source IP is visible, and applications must verify their TLS certificates. "
                "I confirm the provider authorizes this device and current direct source IP, I have no other active VPN or "
                "network protection that would conflict, and I understand Windows snapshots cannot prove every third-party state. "
                "Credentials are temporary and must be entered manually in intended SOCKS5 applications. Session lasts up to 30 minutes."):
            return
        # Dialog runs an event loop: recheck ownership and live state, not just the saved profile.
        if not self._direct_test_idle() or not self._direct_profile_current(index, snapshot):
            messagebox.showinfo("Direct Smart DNS", "Profile or network state changed; confirm a fresh attempt.")
            return
        self.direct_smart_dns_cancelled = False
        session = WindowsDirectProxySession(snapshot, app_idle=lambda: (
            self.direct_proxy_session is session and self._direct_profile_current(index, snapshot)
            and self._direct_test_idle(reserved=True)), os_clear=windows_network_clear, confirmed_this_attempt=True)
        self.direct_proxy_session = session
        self.direct_smart_dns_running = True
        self.lbl_status.configure(text="STARTING DIRECT SOCKS (NOT VPN)", text_color="#F39C12")
        self.lbl_connection_hint.configure(text="Tap to cancel")
        self.lbl_ip.configure(text="Direct IP visible; no public IP probe")
        self.btn_connect.configure(state="normal", text="×", image=None)

        def ready(endpoint):
            self.after(0, lambda: self._direct_proxy_ready(session, endpoint))

        def work():
            acquired = self._restore_lock.acquire(blocking=False)
            failure = False
            try:
                if not acquired:
                    raise ValueError("Recovery busy")
                asyncio.run(session.run(ready))
            except Exception:
                # Do not log exception details or endpoint secrets.
                failure = True
            finally:
                if acquired:
                    self._restore_lock.release()
                self.after(0, lambda: self._finish_direct_proxy(session, failure))

        self.direct_proxy_worker = threading.Thread(target=work, daemon=True)
        try:
            self.direct_proxy_worker.start()
        except Exception:
            session.cancel()
            self._finish_direct_proxy(session, True)

    def open_local_runtime_proxy(self, prof):
        import asyncio
        import copy
        index = self.selected_profile_idx
        snapshot = copy.deepcopy(prof)
        if not self._direct_test_idle() or not self._direct_profile_current(index, snapshot):
            messagebox.showinfo("Local SOCKS runtime", "Wait until the current VPN, recovery or diagnostics are idle.")
            return
        worker = getattr(self, "direct_proxy_worker", None)
        if worker is not None and worker.is_alive():
            return
        try:
            port = runtime_port(snapshot)
        except ValueError as error:
            messagebox.showerror("Local SOCKS runtime", str(error))
            return
        if not messagebox.askyesno("Local SOCKS runtime (not VPN)",
                f"Use the already-running SOCKS5 runtime at 127.0.0.1:{port}?\n\n"
                "I operate or trust this runtime and authorize this one session. It must accept local no-auth SOCKS5. "
                "Only manually configured apps use the temporary authenticated Tapik listener. "
                "The runtime controls outbound traffic and DNS; Tapik does not verify its public IP or remote destination. "
                "No system proxy, TUN, firewall or DNS changes. No fallback. Session lasts up to 30 minutes."):
            return
        if not self._direct_test_idle() or not self._direct_profile_current(index, snapshot):
            messagebox.showinfo("Local SOCKS runtime", "Profile or connection changed; confirm a new attempt.")
            return
        self.direct_smart_dns_cancelled = False
        session = WindowsRuntimeSession(snapshot, app_idle=lambda: (
            self.direct_proxy_session is session and self._direct_profile_current(index, snapshot)
            and self._direct_test_idle(reserved=True)), confirmed_this_attempt=True)
        self.direct_proxy_session = session
        self.direct_smart_dns_running = True
        self.lbl_status.configure(text="STARTING LOCAL RUNTIME SOCKS (NOT VPN)", text_color="#F39C12")
        self.lbl_connection_hint.configure(text="Tap to cancel")
        self.lbl_ip.configure(text="Runtime controls outgoing IP and DNS; not verified")
        self.btn_connect.configure(state="normal", text="×", image=None)

        def ready(endpoint):
            self.after(0, lambda: self._direct_proxy_ready(session, endpoint))

        def work():
            acquired = self._restore_lock.acquire(blocking=False)
            failure = False
            try:
                if not acquired:
                    raise ValueError("Recovery busy")
                asyncio.run(session.run(ready))
            except Exception:
                failure = True
            finally:
                if acquired:
                    self._restore_lock.release()
                self.after(0, lambda: self._finish_direct_proxy(session, failure))

        self.direct_proxy_worker = threading.Thread(target=work, daemon=True)
        try:
            self.direct_proxy_worker.start()
        except Exception:
            session.cancel()
            self._finish_direct_proxy(session, True)

    def _direct_proxy_ready(self, session, endpoint):
        if (getattr(self, "direct_proxy_session", None) is not session
                or self.quitting or self.direct_smart_dns_cancelled or not session.endpoint_active(endpoint)):
            return
        runtime = getattr(session, "runtime_mode", False)
        self.lbl_status.configure(text="LOCAL RUNTIME SOCKS ACTIVE (NOT VPN)" if runtime else "LOCAL SOCKS ACTIVE (NOT VPN)", text_color="#2E8B57")
        self.lbl_connection_hint.configure(text="Tap to stop local SOCKS")
        self.lbl_ip.configure(text=f"Local SOCKS {endpoint.host}:{endpoint.port}; runtime controls outgoing IP" if runtime else f"Local SOCKS {endpoint.host}:{endpoint.port}; direct IP visible")
        self.btn_connect.configure(state="normal", text="×", image=None)
        self.log("[Local Runtime] Application listener ready; no system tunnel." if runtime else "[Direct Smart DNS] Local application proxy ready; TLS TCP 443 named scope only.")
        win = ctk.CTkToplevel(self)
        self.direct_proxy_window = win
        win.title("Local runtime SOCKS — not VPN" if runtime else "Direct local SOCKS — not VPN")
        win.geometry("460x320")
        ctk.CTkLabel(win, text=f"SOCKS5 {endpoint.host}:{endpoint.port}", font=("Segoe UI", 15, "bold")).pack(pady=12)
        ctk.CTkLabel(win, text=("Selected apps, SOCKS5 TCP CONNECT only. Runtime controls DNS and outgoing IP; not verified. "
            "No OS settings changed. Temporary credentials." if runtime else "Approved domain names, remote hostname mode, TCP 443 only. "
            "Source IP visible. Credentials are temporary. No OS proxy settings changed."),
            wraplength=420, justify="left").pack(pady=5)
        secret_label = ctk.CTkLabel(win, text="Credentials hidden", wraplength=420)
        secret_label.pack(pady=10)

        def reveal():
            if (getattr(self, "direct_proxy_session", None) is session
                    and not self.direct_smart_dns_cancelled and session.endpoint_active(endpoint)):
                # Explicit local reveal only; not saved, logged or copied.
                secret_label.configure(text=f"Username: {endpoint.username}\nPassword: {endpoint.password}")
            else:
                secret_label.configure(text="Session stopped; credentials invalid.")
        ctk.CTkButton(win, text="Show temporary credentials", command=reveal).pack(pady=6)
        def stop():
            self._cancel_direct_operation()
            secret_label.configure(text="Session stopping; credentials invalid.")
            self.lbl_status.configure(text="STOPPING LOCAL RUNTIME SOCKS" if runtime else "STOPPING DIRECT SOCKS", text_color="#F39C12")
            self.btn_connect.configure(state="disabled")
        ctk.CTkButton(win, text="Stop local SOCKS", command=stop).pack(pady=6)
        win.protocol("WM_DELETE_WINDOW", stop)

    def _finish_direct_proxy(self, session, failure):
        if getattr(self, "direct_proxy_session", None) is not session:
            return
        # Worker has completed asyncio.run (including OS snapshot executor) and released lock.
        self.direct_proxy_session = None
        self.direct_smart_dns_running = False
        self.direct_smart_dns_cancelled = False
        win = getattr(self, "direct_proxy_window", None)
        self.direct_proxy_window = None
        if win is not None and win.winfo_exists():
            win.destroy()
        prefix = "LOCAL RUNTIME SOCKS" if getattr(session, "runtime_mode", False) else "DIRECT SOCKS"
        self.lbl_status.configure(text=prefix + (" REFUSED / FAILED" if failure else " STOPPED"),
                                  text_color="#E74C3C" if failure else "#2E8B57")
        self.lbl_connection_hint.configure(text="Start local SOCKS (not VPN)")
        self.lbl_ip.configure(text="Local SOCKS stopped; public IP not checked")
        self.btn_connect.configure(state="normal", text="", image=getattr(self, "power_image", None))
        log_prefix = "[Local Runtime]" if getattr(session, "runtime_mode", False) else "[Direct Smart DNS]"
        self.log(log_prefix + (" Local proxy refused or failed; no fallback." if failure
                 else " Local proxy stopped and drained."))

    def toggle_connection(self, *, emergency_profile=None):
        if getattr(self, "direct_smart_dns_running", False):
            if emergency_profile is None and getattr(self, "direct_proxy_session", None) is not None:
                self._cancel_direct_operation()
                self.btn_connect.configure(state="disabled")
                self.lbl_status.configure(text="STOPPING LOCAL RUNTIME SOCKS" if getattr(self.direct_proxy_session, "runtime_mode", False) else "STOPPING DIRECT SOCKS", text_color="#F39C12")
            else:
                messagebox.showinfo("Direct Smart DNS", "Wait for the direct operation to drain; no VPN operation will overlap it.")
            return
        if getattr(self, "target_diagnostics_running", False):
            messagebox.showinfo("Diagnostics", "Cancel or wait for the current diagnostic before connecting.")
            return
        if emergency_profile is not None and (
                self.is_connected or self.is_connecting or self.is_disconnecting or
                getattr(self, "doctor_running", False)):
            messagebox.showinfo("Emergency Connect", "The connection state changed; try again.")
            return
        if emergency_profile is not None and (self.selected_profile_idx is None or
                not 0 <= self.selected_profile_idx < len(self.profiles)):
            messagebox.showinfo("Emergency Connect", "The selected profile changed; confirm it again.")
            return
        if self.selected_profile_idx is None:
            messagebox.showinfo("Info", "Please select a profile first.")
            return
        if self.is_connecting:
            self.cancel_connection()
            return
        if self.is_disconnecting:
            return
        if not self.is_connected:
            worker = getattr(self, "connection_worker", None)
            if worker is not None and worker.is_alive():
                self.log("[Connection] Waiting for the previous connection attempt to finish. Please retry shortly.")
                return
            prof = dict(self.profiles[self.selected_profile_idx])
            if is_direct_profile(prof):
                if emergency_profile is not None or getattr(self, "auto_override", None) is not None:
                    self.auto_override = None
                    messagebox.showinfo("Direct Smart DNS", "Select the direct profile manually; automatic or emergency fallback is not supported.")
                    return
                if prof.get("protocol") == DIRECT_PROXY_PROFILE:
                    self.open_direct_smart_dns_proxy(prof)
                elif prof.get("protocol") == DIRECT_SMART_DNS_PROFILE:
                    self.open_direct_smart_dns_test(prof)
                else:
                    self.open_local_runtime_proxy(prof)
                return
            emergency = emergency_profile is not None
            named_confirmed = False
            if has_named_egress(prof):
                if emergency or getattr(self, "auto_override", None) is not None:
                    self.auto_override = None
                    messagebox.showinfo("Named upstream", "Connect this saved profile manually; no Auto/Emergency route selection.")
                    return
                try:
                    route = route_for_profile(prof)
                except ValueError as error:
                    messagebox.showerror("Named upstream", str(error))
                    return
                if self._named_egress_busy():
                    messagebox.showerror("Named upstream", "Existing connection or network recovery state must be resolved first.")
                    return
                if not messagebox.askyesno("Named upstream — local SOCKS only", consent_text(route, service="bridge_service_routing" in prof, service_udp=prof.get("bridge_service_udp",False))):
                    return
                named_confirmed = True
                self.active_proxy_mode = LOCAL_MODE
            if emergency:
                idx, approved = emergency_profile
                if idx != self.selected_profile_idx or prof != approved:
                    messagebox.showinfo("Emergency Connect", "The selected profile changed; confirm it again.")
                    return
                reason = self._emergency_refusal(prof)
                if reason:
                    messagebox.showinfo("Emergency Connect", reason)
                    return
                self.log(f"[Emergency] Explicit attempt: '{prof['name']}' ({prof['protocol']}); no fallback.")
            else:
                prof.update(getattr(self, "auto_override", None) or {})    # auto mode: this connection only
            self.auto_override = None
            self.is_connecting = True
            self.lbl_connection_hint.configure(text="Tap to cancel")
            self.cancel_requested = False
            self.btn_connect.configure(text="×", image=None, fg_color="#D68910", hover_color="#B9770E")
            self.lbl_status.configure(text="CONNECTING...", text_color="#F39C12")
            self.connection_worker = threading.Thread(
                target=self.connect_vpn, args=(prof,),
                kwargs={"emergency": True} if emergency else {"named_egress_confirmed": True} if named_confirmed else {}, daemon=True)
            self.connection_worker.start()
        else:
            self.is_disconnecting = True
            self.btn_connect.configure(state="disabled", text="…", image=None)
            threading.Thread(target=self.disconnect_vpn, daemon=True).start()

    def cancel_connection(self):
        if getattr(self, "direct_smart_dns_running", False):
            self._cancel_direct_operation()
            return
        self.cancel_requested = True
        self.is_disconnecting = True
        self.watchdog_stop.set()
        self.log("[INFO] Cancelling connection...")
        self.btn_connect.configure(state="disabled", text="…", image=None)

        if self.active_proxy_mode == LOCAL_MODE:
            threading.Thread(target=self._cancel_named_proxy, daemon=True).start()
            return

        def _kill():
            restored = stopped = False
            try:
                setup = getattr(self, "setup_process", None)
                if setup is not None and setup.poll() is None:
                    setup.terminate()
                self._stop_tor_completely()
                self._stop_active_process(force=True)
                if self.active_protocol in ("L2TP", "PPTP", "SSTP"):
                    run_hidden(["rasdial", VPN_CONN_NAME, "/disconnect"])
                worker = getattr(self, "connection_worker", None)
                if worker is not None and worker is not threading.current_thread():
                    worker.join(timeout=10)
                stopped = self._stop_active_process(force=True)
            except Exception as error:
                self.log(f"[Cancel ERROR] {error}")
            finally:
                restored = self._restore_network() and stopped
                self._flush_fakeip_dns()
                self._cleanup_temp_files()
                self.is_disconnecting = False
                self.set_disconnected_ui("DISCONNECTED" if restored else "RECOVERY REQUIRED")

        threading.Thread(target=_kill, daemon=True).start()

    def _activate_post_connect_protections(self):
        if getattr(self, "direct_smart_dns_running", False):
            self._cancel_direct_operation()
            return
        if self._services_mode() and self.active_proxy_mode == "tun" and self.active_protocol in ROUTED_PROTOCOLS:
            self.log("[Services] Kill Switch and Anti-Leak are not used in selected-services mode "
                     "(other traffic is meant to go direct).")
            return
        if getattr(self, "emergency_active", False) or self.settings.get("anti_leak", True):
            ipv6_rule = "all"
            meta = self.bridge_meta
            if meta is not None and self.active_proxy_mode == "tun":
                connect_host, has_ipv6 = meta
                if ":" in (connect_host or ""):
                    ipv6_rule = "none"
                elif has_ipv6:
                    ipv6_rule = "physical"
            self.leak_manager.enable_protection(protocol=self.active_protocol or "SSTP", ipv6_rule=ipv6_rule)
        if getattr(self, "emergency_active", False) or self.settings.get("kill_switch", False):
            self.ks_manager.tor_paths = []
            if self.active_protocol == "Tor Network":
                for name in ("tor.exe", "lyrebird.exe", "snowflake-client.exe"):
                    path = self._find_exe(name)
                    if path:
                        self.ks_manager.tor_paths.append(path)
            self.ks_manager.direct_programs = []
            if getattr(self, "domestic_used", False):
                exe = self._find_exe("sing-box.exe")
                if exe:
                    self.ks_manager.direct_programs.append(exe)
            self.ks_manager.enable(allowed_ips=self.current_server_ips)

    def _start_ras_watchdog(self):
        """مانیتورینگ لحظه‌ای اتصال SSTP/L2TP/PPTP برای تشخیص قطع شدن در پس‌زمینه"""
        self.watchdog_stop.clear()

        def _watch():
            while not self.watchdog_stop.is_set() and self.is_connected:
                time.sleep(3)
                if self.watchdog_stop.is_set() or not self.is_connected:
                    break
                res = run_hidden(["rasdial"])
                if VPN_CONN_NAME not in res.stdout:
                    self.log("[WARNING] VPN connection dropped unexpectedly in the background!")
                    if self.ks_manager.active:
                        self.log("[KillSwitch] Internet remains BLOCKED to prevent IP leak! Click CONNECT or Emergency Restore.")
                        self.set_disconnected_ui(status_text="DROPPED (KILL SWITCH LOCKED)")
                    else:
                        self.leak_manager.disable_protection()
                        self.set_disconnected_ui(status_text="DISCONNECTED (DROPPED)")
                    break

        threading.Thread(target=_watch, daemon=True).start()

    def _fmt_bytes(self, b):
        if b < 1024:
            return f"{b:.0f} B"
        elif b < 1024 ** 2:
            return f"{b / 1024:.1f} KB"
        elif b < 1024 ** 3:
            return f"{b / (1024 ** 2):.2f} MB"
        return f"{b / (1024 ** 3):.2f} GB"

    def _get_vpn_adapter_bytes(self):
        """خواندن سریع و مطمئن بایت‌های دریافتی و ارسالی با netstat -e (پشتیبانی از اعداد انگلیسی و فارسی)"""
        import re
        persian_digits = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")
        res = run_hidden(["netstat", "-e"])
        for line in res.stdout.splitlines():
            clean = line.translate(persian_digits).strip()
            nums = re.findall(r"\d+", clean)
            if len(nums) >= 2 and (clean.lower().startswith("bytes") or "بایت" in clean):
                try:
                    return int(nums[0]), int(nums[1])
                except Exception:
                    pass
        return None, None

    def _ping_1111(self):
        """گرفتن پینگ از 1.1.1.1 با ping و در صورت بلاک بودن ICMP، تست تاخیر اتصال TCP به پورت 443 کلودفلر"""
        if self.active_protocol == "Tor Network":
            return None, "برای Tor قابل اندازه‌گیری نیست"
        import re
        persian_digits = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")
        res = run_hidden(["ping", "-n", "1", "-w", "1500", "1.1.1.1"])
        out = res.stdout.translate(persian_digits)
        if res.returncode == 0 and ("time=" in out.lower() or "time<" in out.lower() or "ms" in out.lower() or "زمان" in out):
            m = re.search(r"(?:time|زمان)[=<:\s]+(\d+)\s*ms", out, re.IGNORECASE)
            ms = int(m.group(1)) if m else 1
            if ms <= 120:
                qual = "عالی (Excellent)"
            elif ms <= 250:
                qual = "خوب (Good)"
            elif ms <= 450:
                qual = "متوسط (Fair)"
            else:
                qual = "ضعیف / کند (Poor)"
            return ms, qual

        try:
            t0 = time.perf_counter()
            s = socket.create_connection(("1.1.1.1", 443), timeout=2.5)
            s.close()
            ms = max(1, int((time.perf_counter() - t0) * 1000))
            if ms <= 180:
                qual = "عالی - TCP (ICMP بسته است)"
            elif ms <= 350:
                qual = "خوب - TCP (ICMP بسته است)"
            elif ms <= 600:
                qual = "متوسط / کمی کند - TCP"
            else:
                qual = "ضعیف / بسیار کند - TCP"
            return ms, qual
        except Exception:
            return None, "قطع / تایم‌اوت (Timeout)"

    def _find_vpn_adapter(self):
        """The adapter the tunnel uses: sing-box TUN, or the adapter that appeared when connecting."""
        counters = adapter_counters()
        if "MyVPN_TUN" in counters:
            return "MyVPN_TUN"
        if VPN_CONN_NAME in counters:
            return VPN_CONN_NAME
        new = [name for name in counters if name not in self.adapters_before]
        for name in new:
            if any(k in name.lower() for k in ("openvpn", "tap", "wintun", "vpn", "ppp")):
                return name
        return new[0] if new else None

    def _session_bytes(self):
        """(sent, received) by the tunnel only. Bridge: exactly what the bridge counts;
        others: the VPN adapter's own counters (never the total of every adapter)."""
        client = self.bridge_client
        if client is not None:
            return client.bytes_up, client.bytes_down
        if self.active_proxy_mode == LOCAL_MODE:
            return None
        if self.vpn_adapter is None:
            self.vpn_adapter = self._find_vpn_adapter()
        if self.vpn_adapter:
            values = adapter_counters().get(self.vpn_adapter)
            if values:
                return values
        return None

    def _start_traffic_monitor(self):
        self.traffic_stop.clear()
        self.session_start_time = time.time()
        self.vpn_adapter = None
        self.after(0, self.speed_graph.clear)

        def _monitor():
            base = None
            prev = None
            prev_t = time.time()
            tick = 0
            ping_text, ping_color = "-", "gray"
            while not self.traffic_stop.is_set() and self.is_connected:
                time.sleep(2.0)
                if self.traffic_stop.is_set() or not self.is_connected:
                    break
                tick += 1
                now = time.time()
                dt = max(now - prev_t, 0.1)
                prev_t = now
                elapsed = int(now - (self.session_start_time or now))
                h, rem = divmod(elapsed, 3600)
                m, sec = divmod(rem, 60)
                counters = self._session_bytes()
                up_bps = down_bps = 0
                total = None
                if counters is not None:
                    if base is None:
                        base = (0, 0) if self.bridge_client is not None else counters
                        prev = base
                    up_bps = max(0.0, (counters[0] - prev[0]) / dt)
                    down_bps = max(0.0, (counters[1] - prev[1]) / dt)
                    total = max(0, counters[0] - base[0] + counters[1] - base[1])
                    prev = counters
                client = self.bridge_client
                if client is not None:
                    rtt = client.rtt_ms
                    if rtt is not None:
                        ping_text = f"{rtt} ms"
                        ping_color = "#2ECC71" if rtt <= 250 else ("#F39C12" if rtt <= 600 else "#E74C3C")
                    elif not client.connected:
                        ping_text, ping_color = "reconnecting", "#F39C12"
                elif tick % 5 == 1 and self.active_proxy_mode != LOCAL_MODE:  # legacy tunnel probe
                    ms, qual = self._ping_1111()
                    if ms is not None:
                        ping_text = f"{ms} ms"
                        ping_color = "#2ECC71" if ms <= 250 else ("#F39C12" if ms <= 450 else "#E74C3C")
                    else:
                        ping_text, ping_color = "-", "gray"
                values = {
                    "down": fmt_rate(down_bps) if counters is not None else "-",
                    "up": fmt_rate(up_bps) if counters is not None else "-",
                    "total": fmt_bytes(total) if total is not None else "-",
                    "time": f"{h:02d}:{m:02d}:{sec:02d}",
                }

                def _update(values=values, up=up_bps, down=down_bps, pt=ping_text, pc=ping_color):
                    for key, text in values.items():
                        self.stat_labels[key].configure(text=text)
                    self.stat_labels["ping"].configure(text=pt, text_color=pc)
                    self.speed_graph.add(up, down)
                    if self.active_proxy_mode == LOCAL_MODE:
                        self._refresh_named_status()
                    elif self.has_tray:
                        self.tray.set_title(f"TapikVPN - connected  ↓ {values['down']}  ↑ {values['up']}")
                self.after(0, _update)

        threading.Thread(target=_monitor, daemon=True).start()

    def open_bridge_account(self):
        from tapik_bridge.windows_account_dialog import open_dialog
        return open_dialog(self, known_hosts=BRIDGE_KNOWN_HOSTS_FILE, version=CLIENT_VERSION,
                           device_name=platform.node()[:60], profiles_file=PROFILES_FILE)

    def _show_bridge_account(self):
        label = getattr(self, "bridge_balance_label", None)
        if label is None:
            return
        client = getattr(self, "bridge_client", None)
        if self.active_protocol != "Tapik Bridge" or not getattr(client, "use_tls", False):
            label.configure(text="")
            return
        snap = getattr(client, "verified_account_snapshot", None)
        if snap is None:
            label.configure(text="")
            return
        choices = [c.label for c in snap.choices if c.enabled]
        text = "، ".join(choices[:2])
        if len(choices) > 2:
            text += f" (+{len(choices)-2})"
        label.configure(text=snap.balance + "\n" + (text or snap.state))

    def set_connected_ui(self):
        def _update():
            if self.cancel_requested or self.is_disconnecting:
                return
            self.is_connecting = False
            self.is_connected = True
            self._show_bridge_account()
            self.lbl_connection_hint.configure(text="Tap to disconnect")
            self.conn_card.configure(fg_color="#173E43")
            self.btn_connect.configure(state="normal", text="", image=getattr(self, "power_image", None), fg_color="#00A68F", hover_color="#008F7A")
            if self.active_proxy_mode == LOCAL_MODE:
                self.lbl_connection_hint.configure(text="Tap to stop local SOCKS")
                self._refresh_named_status()
            elif self.active_protocol == "Tor Network" and self.active_proxy_mode == "system":
                self.lbl_status.configure(text="PROXY CONNECTED — WEBRTC MAY LEAK", text_color="#F39C12")
            elif self.active_protocol == "Tor Network" and self.active_proxy_mode == "tun":
                self.lbl_status.configure(text="TUN STARTED — CONNECTION UNVERIFIED", text_color="#F39C12")
            else:
                self.lbl_status.configure(text="CONNECTED", text_color="#2ECC71")
            self._start_traffic_monitor()
            # تاخیر ۲ ثانیه‌ای برای تثبیت مسیرهای شبکه قبل از استعلام IP جدید
            if self.active_proxy_mode != LOCAL_MODE:
                self.after(2000, self.update_public_ip)
        self.after(0, _update)

    def _scan_leftovers(self):
        """Stale VPN routes, Tapik firewall rules without a session, and filtered answers in the DNS cache."""
        from tapik_bridge import netclean
        policy = getattr(self.ks_manager, "policy", None)
        ks_busy = bool(self.ks_manager.active or getattr(policy, "saved", None) is not None
                       or os.path.exists(getattr(policy, "path", "") or "network_recovery.json"))
        leak = getattr(self, "leak_manager", None)
        leak_busy = bool(getattr(leak, "active", False))
        found = netclean.collect_windows(run_hidden, connected=self.is_connected, ks_recovery=ks_busy,
                                         antileak_recovery=leak_busy)
        cache = run_hidden(["ipconfig", "/displaydns"])
        found += netclean.dns_cache_finding(netclean.sinkhole_records(netclean.parse_displaydns(cache.stdout or "")))
        return found

    def _clean_leftovers(self, include_foreign=False, quiet=False):
        from tapik_bridge import netclean
        with self._restore_lock:
            if getattr(self, "direct_smart_dns_running", False):
                self.log("[Clean] Direct HTTPS test is reserved; cleanup not run.")
                return [], []
            found = self._scan_leftovers()
            done, _ = netclean.apply(found, run_hidden, include_foreign, False,
                                     os.path.join(APP_DIR, "clean_backup.json"), self.log)
        for line in netclean.report(found, done):
            if not (quiet and line.startswith("[Clean] Items made")):
                self.log(line)
        if quiet and any(not f["ours"] for f in found):
            self.log("[Clean] Leftovers of other VPNs may break the connection: Settings > Clean network leftovers.")
        return found, done

    def clean_network(self):
        """Settings button: list every leftover, then remove all of them after confirmation (undo is kept)."""
        if self.is_connected or self.is_connecting or getattr(self, "direct_smart_dns_running", False):
            messagebox.showinfo("Clean network leftovers", "Disconnect first.")
            return

        def work():
            try:
                found = self._scan_leftovers()
            except Exception as error:
                self.log(f"[Clean] scan failed: {error}")
                return
            if not found:
                self.log("[Clean] Nothing to clean.")
                self.after(0, lambda: messagebox.showinfo("Clean network leftovers", "Nothing to clean."))
                return

            def ask():
                text = "\n".join("• " + f["detail"] for f in found)
                if messagebox.askyesno("Clean network leftovers",
                                       text + "\n\nRemove these? 'Undo cleanup' puts them back."):
                    threading.Thread(target=lambda: self._clean_leftovers(include_foreign=True), daemon=True).start()
            self.after(0, ask)
        threading.Thread(target=work, daemon=True).start()

    def undo_clean_network(self):
        if getattr(self, "direct_smart_dns_running", False):
            messagebox.showinfo("Direct Smart DNS", "Wait for the HTTPS test to finish.")
            return
        from tapik_bridge import netclean

        def work():
            with self._restore_lock:
                if getattr(self, "direct_smart_dns_running", False):
                    self.log("[Clean] Direct HTTPS test is reserved; undo not run.")
                    return
                n = netclean.undo_last(run_hidden, os.path.join(APP_DIR, "clean_backup.json"), self.log)
                self.log(f"[Clean] Restored {n} items." if n else "[Clean] Nothing to undo.")
        threading.Thread(target=work, daemon=True).start()

    def open_target_diagnostics(self):
        if getattr(self, "direct_smart_dns_running", False):
            return
        from tapik_bridge.gui_target_diagnostics import TargetDiagnostics
        existing = getattr(self, "target_diagnostics_window", None)
        if existing is not None and existing.winfo_exists():
            existing.deiconify()
            existing.lift()
            return

        def selected_profile():
            index = self.selected_profile_idx
            if index is None or not 0 <= index < len(self.profiles):
                raise ValueError("Select an existing profile")
            return os.path.abspath(PROFILES_FILE), index + 1

        def acquire():
            if (self.is_connected or self.is_connecting or self.is_disconnecting or self.quitting or
                    getattr(self, "doctor_running", False) or getattr(self, "direct_smart_dns_running", False)):
                return False
            self.target_diagnostics_running = True
            self.doctor_running = True
            return True

        def release():
            self.target_diagnostics_running = False
            self.doctor_running = False

        self.target_diagnostics_window = TargetDiagnostics(
            self, selected_profile=selected_profile, acquire=acquire, release=release)

    def run_doctor(self):
        """Network diagnostics (tapik_bridge.diagnose) in the background; the report goes to the log."""
        if getattr(self, "doctor_running", False) or getattr(self, "direct_smart_dns_running", False):
            return
        bridge = None
        if self.profiles and self.selected_profile_idx is not None:
            prof = self.profiles[self.selected_profile_idx]
            port = str(prof.get("port") or "")
            if prof.get("protocol") == "Tapik Bridge" and prof.get("server") and port.isdigit():
                bridge = (prof["server"], int(port), prof.get("bridge_domain") or None)
        proxy = None
        client = self.bridge_client
        if self.is_connected and client is not None and getattr(client, "listen_port", 0):
            from tapik_bridge.diagnose.speedtest import Socks5
            proxy = Socks5("127.0.0.1", client.listen_port)    # speed through the Bridge, next to the raw path
        self.doctor_running = True
        self.log("[Doctor] Running network diagnostics (about 1 minute)..."
                 + (" Connected: results describe the VPN path." if self.is_connected else ""))

        def work():
            from tapik_bridge.diagnose import run
            from tapik_bridge.diagnose.text import format_report, format_verdict
            from tapik_bridge.gui_doctor import save_report
            try:
                report = run(bridge=bridge, proxy=proxy)
                for line in (format_report(report, "fa") + "\n" + format_verdict(report, "fa")).splitlines():
                    self.log("[Doctor] " + line)
                html_path = os.path.join(tempfile.gettempdir(), "tapik-doctor.html")
                try:
                    save_report(html_path, report, redact=True)
                    self.log(f"[Doctor] HTML report (addresses hidden): {html_path}")
                except OSError as error:
                    html_path = None
                    self.log(f"[Doctor] could not save the HTML report: {error}")
                n = report["counts"]
                summary = (f"{report['verdict']['headline_fa']}\n\n"
                           f"{n['fail']} problems, {n['warn']} warnings, {n['ok']} OK.\n"
                           "Details and advice are in the Log tab."
                           + ("\nThe HTML report opens in your browser." if html_path else ""))
                if html_path:
                    os.startfile(html_path)
                self.after(0, lambda: messagebox.showinfo("Network diagnostics", summary))
            except Exception as error:
                self.log(f"[Doctor] failed: {type(error).__name__}: {error}")
            finally:
                self.doctor_running = False
        threading.Thread(target=work, daemon=True).start()

    def auto_connect(self):
        """Quick doctor, then connect with the profile that suits this network best (autoprotocol).
        Only the user's own profiles are tried; saved profiles are not changed; never a direct route."""
        if self.is_connected or self.is_connecting or getattr(self, "doctor_running", False) or getattr(self, "direct_smart_dns_running", False):
            messagebox.showinfo("Auto", "Disconnect first (or wait for the running diagnosis).")
            return
        vpn_profiles = [p for p in self.profiles if not is_direct_profile(p)]
        if not vpn_profiles:
            messagebox.showinfo("Auto", "Add at least one VPN profile first; direct Smart DNS tests are manual only.")
            return
        if self.selected_profile_idx is not None and has_named_egress(self.profiles[self.selected_profile_idx]):
            messagebox.showinfo("Auto", "Named upstream profiles require a manual confirmed local SOCKS connection.")
            return
        eligible = [prof for prof in vpn_profiles if not has_named_egress(prof)]
        if not eligible:
            messagebox.showinfo("Auto", "No ordinary profile is available for automatic selection.")
            return
        bridge = None
        for prof in eligible:
            port = str(prof.get("port") or "")
            if prof.get("protocol") == "Tapik Bridge" and prof.get("server") and port.isdigit():
                bridge = (prof["server"], int(port), prof.get("bridge_domain") or None)
                break
        self.doctor_running = True
        self.log("[Auto] Testing this network to choose a profile (about 20 s)...")

        def work():
            from tapik_bridge.autoprotocol import explain, rank
            from tapik_bridge.diagnose import run
            try:
                report = run(bridge=bridge, quick=True)
                order = rank(eligible, report["verdict"])
                self.log(f"[Auto] {report['verdict']['headline_fa']}")
                for line in explain(order).splitlines():
                    self.log("[Auto] " + line)
                best = order[0]
                idx = next(i for i, p in enumerate(self.profiles) if p is best["profile"])
                override = {}
                if best["fragment"] and not best["profile"].get("bridge_fragment"):
                    override["bridge_fragment"] = best["fragment"]
                    self.log(f"[Auto] This connection splits the ClientHello ({best['fragment']}).")

                def go():
                    self.select_profile(idx)
                    self.auto_override = override
                    self.toggle_connection()
                self.after(0, go)
            except Exception as error:
                self.log(f"[Auto] failed: {type(error).__name__}: {error}")
            finally:
                self.doctor_running = False
        threading.Thread(target=work, daemon=True).start()

    def fail_connect(self, text, status_text="DISCONNECTED"):
        """Log the error, show it to the user and return the UI to the disconnected state."""
        self.log(f"[ERROR] {text}")
        self.after(0, lambda: messagebox.showerror("Connection failed", text))
        self.set_disconnected_ui(status_text)
        if not getattr(self, "emergency_active", False):
            self.auto_doctor()

    def auto_doctor(self, every=600):
        """After a failed connection: a quick diagnosis (no speed test) into the log, at most every 10 minutes."""
        if getattr(self, "direct_smart_dns_running", False):
            return
        now = time.time()
        if getattr(self, "doctor_running", False) or now - getattr(self, "auto_doctor_at", 0) < every:
            self.log("[Doctor] To find the cause, use Settings > Network diagnostics.")
            return
        self.auto_doctor_at = now
        bridge = None
        if self.profiles and self.selected_profile_idx is not None:
            prof = self.profiles[self.selected_profile_idx]
            port = str(prof.get("port") or "")
            if prof.get("protocol") == "Tapik Bridge" and prof.get("server") and port.isdigit():
                bridge = (prof["server"], int(port), prof.get("bridge_domain") or None)
        self.doctor_running = True
        self.log("[Doctor] Checking why the connection failed (quick diagnosis)...")

        def work():
            from tapik_bridge.diagnose import run
            from tapik_bridge.diagnose.text import format_verdict
            try:
                report = run(bridge=bridge, quick=True)
                for c in report["checks"]:
                    if c["status"] == "fail":
                        self.log(f"[Doctor] [FAIL] {c['summary']}" + (f" -> {c['hint_fa']}" if c["hint_fa"] else ""))
                for line in format_verdict(report, "fa").splitlines():
                    self.log("[Doctor] " + line)
                self.log("[Doctor] Full report: Settings > Network diagnostics.")
            except Exception as error:
                self.log(f"[Doctor] failed: {type(error).__name__}: {error}")
            finally:
                self.doctor_running = False
        threading.Thread(target=work, daemon=True).start()

    def set_disconnected_ui(self, status_text="DISCONNECTED", *, stop_bridge=True, named_attempt=False):
        named = named_attempt or getattr(self, "active_proxy_mode", None) == LOCAL_MODE
        if stop_bridge:
            self._stop_bridge()
        if getattr(self, "active_proxy_mode", None) == LOCAL_MODE:
            self.active_proxy_mode = None

        def _update():
            self.traffic_stop.set()
            self.is_connecting = False
            self.is_connected = False
            if getattr(self, "bridge_balance_label", None) is not None:
                self.bridge_balance_label.configure(text="")
            self.lbl_connection_hint.configure(text="Tap to connect")
            self.conn_card.configure(fg_color="#293342")
            self.btn_connect.configure(state="normal", text="", image=getattr(self, "power_image", None), fg_color="#435064", hover_color="#1557BA")
            self.lbl_status.configure(text=status_text, text_color="#E74C3C")
            for label in self.stat_labels.values():
                label.configure(text="-", text_color=("gray10", "gray90"))
            if self.has_tray:
                self.tray.set_title(f"TapikVPN - {status_text.lower()}")
            if named:
                self.lbl_ip.configure(text="Local SOCKS stopped; public IP not checked")
            elif not getattr(self, "emergency_active", False):
                self.after(1000, self.update_public_ip)
        self.after(0, _update)

    def _named_egress_busy(self):
        """Do not disturb another connection or any saved OS recovery state."""
        policy = getattr(self.ks_manager, "policy", None)
        setup = getattr(self, "setup_process", None)
        recovery_paths = (getattr(policy, "path", None),
                          getattr(self.leak_manager, "recovery_path", None),
                          getattr(_PROXY_STATE, "path", None))
        return bool(
            self.active_process is not None or self.bridge_client is not None
            or (setup is not None and setup.poll() is None)
            or self.ks_manager.active or getattr(policy, "saved", None) is not None
            or getattr(policy, "error", None) or self.leak_manager.active
            or getattr(_PROXY_STATE, "saved", None) is not None or getattr(_PROXY_STATE, "error", None)
            or any(path and os.path.exists(path) for path in recovery_paths)
            or getattr(self, "fakeip_used", False))

    def _refresh_named_status(self):
        if self.active_proxy_mode != LOCAL_MODE:
            return
        client = self.bridge_client
        route = getattr(client, "egress_route", None)
        if getattr(client, "service_routing", None) is not None:
            route = "service-routing"
        scope = current_scope(client, route) if client is not None and route else None
        if scope is None:
            self.lbl_status.configure(text="NAMED SOCKS — WAITING FOR ACK", text_color="#F39C12")
            self.lbl_ip.configure(text="No approved MUX route; streams are refused until acknowledgement")
        else:
            self.lbl_status.configure(text="NAMED SOCKS — LOCAL ONLY", text_color="#F39C12")
            self.lbl_ip.configure(text=f"127.0.0.1:{client.listen_port} | {route} | {scope_label(scope)}")
        if self.has_tray:
            self.tray.set_title("TapikVPN - named local SOCKS (not system VPN)")

    def _connect_named_egress(self, prof, confirmed):
        """Separate local listener path: no ordinary VPN startup or OS changes."""
        if confirmed is not True:
            self.log("[ERROR] Named egress needs explicit connection consent.")
            self.after(0, lambda: messagebox.showerror("Named upstream", "Explicit consent is required."))
            if self.active_proxy_mode == LOCAL_MODE:
                self.set_disconnected_ui(stop_bridge=False)
            return
        owned = None
        try:
            route = route_for_profile(prof)
            if route is None or self._named_egress_busy():
                raise BridgeError("Existing connection or network recovery state must be resolved first")
            self.active_proxy_mode = LOCAL_MODE
            self.active_protocol = "Tapik Bridge"
            self.emergency_active = False
            self.watchdog_stop.set()
            if self.cancel_requested:
                return
            self.log(f"[Bridge] Requesting operator-approved upstream '{route}' (local SOCKS only).")
            owned, port, scope = start_named_proxy(
                prof, confirmed=True, cancelled=lambda: self.cancel_requested,
                factory=BridgeClient, known_hosts_path=BRIDGE_KNOWN_HOSTS_FILE, log=self.log,
                client_version=CLIENT_VERSION, device_id=self.settings.get("device_id", ""),
                device_name=platform.node()[:60])
            if self.cancel_requested:
                owned.stop()
                return
            self.bridge_client = owned
            if self.cancel_requested:
                self._stop_bridge()
                return
            self.log(f"[Bridge] Acknowledged '{route}': 127.0.0.1:{port} — {scope_label(scope)}.")
            self.log("[Bridge] Local SOCKS only; no system proxy, TUN, DNS or firewall changes. Not whole-device protection.")
            self.set_connected_ui()
        except NamedEgressCancelled:
            # start_named_proxy already closed its own attempt.
            return
        except Exception as error:
            if owned is not None:
                if self.bridge_client is owned:
                    self._stop_bridge()
                else:
                    owned.stop()
            if self.cancel_requested:
                return
            detail = str(error)
            self.log(f"[Bridge ERROR] {detail}")
            self.after(0, lambda d=detail: messagebox.showerror("Named upstream", d))
            # Avoid the ordinary failure path (auto-doctor/external probes,
            # OS recovery), and do not stop a pre-existing unrelated listener.
            self.set_disconnected_ui(stop_bridge=False, named_attempt=True)

    def _cancel_named_proxy(self):
        self.cancel_requested = True
        self.watchdog_stop.set()
        worker = getattr(self, "connection_worker", None)
        if worker is not None and worker is not threading.current_thread():
            worker.join(timeout=10)
        client = self.bridge_client
        if client is not None and getattr(client, "egress_route", None) is None:
            self.log("[Bridge ERROR] Unrelated connection retained; recovery may be required.")
            self.is_disconnecting = False
            self.set_disconnected_ui("RECOVERY REQUIRED", stop_bridge=False)
            return
        try:
            self._stop_bridge()
        finally:
            self.is_disconnecting = False
            self.set_disconnected_ui(stop_bridge=False)

    def connect_vpn(self, prof, *, emergency=False, named_egress_confirmed=False):
        if is_direct_profile(prof) or getattr(self, "direct_smart_dns_running", False):
            self.log("[Direct Smart DNS] A standalone HTTPS test is not a VPN connection; refused normal VPN startup.")
            return
        if has_named_egress(prof):
            self._connect_named_egress(prof, named_egress_confirmed is True and not emergency)
            return
        self.emergency_active = emergency is True
        if self.emergency_active:
            reason = self._emergency_refusal(prof)
            if reason:
                self.fail_connect(reason)
                return
        try:
            self._connect_vpn(prof)
        except Exception as error:
            if CRASH_WRITER:
                CRASH_WRITER("error while connecting", type(error), error, error.__traceback__)
            self.log(f"[ERROR] Connection failed: {type(error).__name__}: {error}")
            try:
                self._stop_active_process(force=True)
            except Exception:
                pass
            if not self.ks_manager.active:
                self.leak_manager.disable_protection()
            self._stop_tor_completely()
            self._cleanup_temp_files()
            self.set_disconnected_ui()

    def _connect_vpn(self, prof):
        if is_direct_profile(prof) or getattr(self, "direct_smart_dns_running", False):
            return
        if self.cancel_requested:
            return
        if has_named_egress(prof):
            self.log("[ERROR] Named upstream cannot enter the legacy connector.")
            return
        proto = prof["protocol"]
        self.active_protocol = proto
        self.active_proxy_mode = None
        self.watchdog_stop.set()
        self.log(f"--- Starting {proto} connection to '{prof['name']}' ---")

        if self.ks_manager.active or getattr(getattr(self.ks_manager, "policy", None), "saved", None) is not None:
            if getattr(self, "emergency_active", False):
                self.fail_connect("Emergency Connect will not release an active Kill Switch.")
                return
            self.ks_manager.disable(silent=True)
        if getattr(getattr(self, "leak_manager", None), "active", False):
            if getattr(self, "emergency_active", False):
                self.fail_connect("Emergency Connect will not release existing Anti-Leak protection.")
                return
            self.leak_manager.disable_protection()
        if self.active_process is not None and not self._stop_active_process(force=True):
            self.fail_connect("The previous connection process is still running and could not be stopped. "
                              "Run TapikVPN as Administrator or restart Windows.")
            return
        self._stop_orphans()
        try:
            self._clean_leftovers(quiet=True)     # Tapik's own leftovers only; others are just reported
        except Exception as error:
            self.log(f"[Clean] skipped: {error}")

        self.current_server_ips = resolve_host_ips(prof.get("server", ""))
        self.bridge_meta = None
        self.adapters_before = set(adapter_counters())

        if (proto not in ("Tor Network", "OpenVPN", "Sing-box JSON") and prof.get("server")
                and not self.current_server_ips):
            self.fail_connect(f"Server address not found: {prof['server']}\n"
                              "Check the address (spelling, no extra text) and your internet connection.")
            return

        if self.cancel_requested:
            return
        if proto == "Tor Network":
            self._connect_tor(prof)
        elif proto in ("L2TP", "PPTP", "SSTP"):
            self._connect_ras(prof)
        elif proto == "OpenVPN":
            self._connect_openvpn(prof)
        elif proto in ("SOCKS5", "HTTP Proxy"):
            if prof.get("use_tun", True):
                self._connect_proxy_tun(prof)
            else:
                self._connect_system_proxy(prof)
        elif proto in ("VLESS / Trojan Link", "WireGuard"):
            self._connect_proxy_link(prof)
        elif proto == "Sing-box JSON":
            self._connect_singbox_json(prof["singbox_path"])
        elif proto == "Tapik Bridge":
            self._connect_bridge(prof)

    def _connect_ras(self, prof):
        proto, server, user, pwd, psk = prof["protocol"], prof["server"], prof["username"], prof["password"], prof["psk"]
        if proto == "L2TP":
            ps_cmd = (
                f'Remove-VpnConnection -Name "{VPN_CONN_NAME}" -Force -ErrorAction SilentlyContinue; '
                f'Add-VpnConnection -Name "{VPN_CONN_NAME}" -ServerAddress {ps_literal(server)} '
                f'-TunnelType L2tp -L2tpPsk {ps_literal(psk)} -AuthenticationMethod Pap,Chap,MSChapv2 '
                f'-EncryptionLevel Optional -SplitTunneling:$false -Force'
            )
        elif proto == "PPTP":
            ps_cmd = (
                f'Remove-VpnConnection -Name "{VPN_CONN_NAME}" -Force -ErrorAction SilentlyContinue; '
                f'Add-VpnConnection -Name "{VPN_CONN_NAME}" -ServerAddress {ps_literal(server)} '
                f'-TunnelType Pptp -AuthenticationMethod Pap,Chap,MSChapv2 '
                f'-EncryptionLevel Optional -SplitTunneling:$false -Force'
            )
        else:
            ps_cmd = (
                f'Remove-VpnConnection -Name "{VPN_CONN_NAME}" -Force -ErrorAction SilentlyContinue; '
                f'Add-VpnConnection -Name "{VPN_CONN_NAME}" -ServerAddress {ps_literal(server)} '
                f'-TunnelType Sstp -AuthenticationMethod Pap,Chap,MSChapv2 '
                f'-EncryptionLevel Optional -SplitTunneling:$false -Force'
            )

        self.log(f"Configuring Windows {proto} adapter (Full Tunnel)...")
        self.active_process = self._launch_process(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace", creationflags=CREATE_NO_WINDOW
        )
        _, stderr = self.active_process.communicate()
        if self.cancel_requested:
            return
        if self.active_process.returncode != 0:
            self.log(f"[ERROR] PowerShell setup failed:\n{stderr.strip()}")
            self.set_disconnected_ui()
            return

        self.log("Dialing VPN via rasdial...")
        self.active_process = self._launch_process(
            ["rasdial", VPN_CONN_NAME, user, pwd],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace", creationflags=CREATE_NO_WINDOW
        )
        stdout, stderr = self.active_process.communicate()
        if self.cancel_requested:
            return

        if stdout.strip():
            self.log(stdout.strip())
        if self.active_process.returncode == 0:
            self._activate_post_connect_protections()
            self.log("[SUCCESS] VPN Connected!")
            self.set_connected_ui()
            self._start_ras_watchdog()
        else:
            if stderr.strip():
                self.log(f"[ERROR] {stderr.strip()}")
            self.log("[ERROR] Dial failed.")
            self.set_disconnected_ui()

    def _find_exe(self, name, extra_paths=None):
        candidates = [os.path.join(os.getcwd(), "bin", name), os.path.join(os.getcwd(), name)]
        if extra_paths:
            candidates.extend(extra_paths)
        for path in candidates:
            if os.path.exists(path):
                return path
        return None

    def _auto_install(self, component):
        """Run setup_windows.ps1 for one missing runtime (sing-box, Tor, OpenVPN)."""
        script = os.path.join(os.getcwd(), "setup_windows.ps1")
        if not os.path.exists(script):
            return False
        self.log(f"[Setup] {component} is missing; downloading and installing it automatically...")
        try:
            if self.cancel_requested:
                return False
            proc = self._launch_process(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script,
                 "-Role", "client", "-Only", component, "-NoPause"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
                creationflags=CREATE_NO_WINDOW,
            )
            self.setup_process = proc
            for line in proc.stdout:
                if self.cancel_requested:
                    proc.terminate()
                    return False
                if line.strip():
                    self.log(f"[Setup] {line.strip()}")
            return proc.wait() == 0
        except Exception as e:
            self.log(f"[Setup ERROR] {e}")
            return False

    def _launch_process(self, *args, **kwargs):
        if self.cancel_requested:
            raise RuntimeError("Connection cancelled")
        process = subprocess.Popen(*args, **kwargs)
        if self.cancel_requested:
            process.kill()
            process.wait(timeout=5)
            raise RuntimeError("Connection cancelled")
        return process

    def _require_exe(self, name, component, extra_paths=None):
        if self.cancel_requested:
            raise RuntimeError("Connection cancelled")
        path = self._find_exe(name, extra_paths)
        if path is None and not getattr(self, "emergency_active", False) and self._auto_install(component):
            path = self._find_exe(name, extra_paths)
        if self.cancel_requested:
            raise RuntimeError("Connection cancelled")
        return path

    def _connect_tor(self, prof):
        tor_exe = self._require_exe(
            "tor.exe",
            "tor",
            [
                os.path.join(os.getcwd(), "bin", "Tor", "tor.exe"),
                r"C:\Program Files\Tor Browser\Browser\TorBrowser\Tor\tor.exe",
            ],
        )
        if not tor_exe:
            self.log("[ERROR] tor.exe not found! Put tor.exe inside MyVPN\\bin\\ (from Tor Expert Bundle or Tor Browser).")
            self.set_disconnected_ui()
            return

        # ذخیره کش شبکه Tor در پوشه ثابت tor_data تا در دفعات بعدی سریع‌تر لود شود
        data_dir = os.path.join(os.getcwd(), "tor_data")
        os.makedirs(data_dir, exist_ok=True)
        torrc_lines = [
            "SocksPort 127.0.0.1:9050",
            "DNSPort 127.0.0.1:9053",
            "AutomapHostsOnResolve 1",
            f"DataDirectory {data_dir}",
        ]
        bridges = [ln.strip() for ln in prof.get("tor_bridges", "").splitlines() if ln.strip()]
        if bridges:
            torrc_lines.append("UseBridges 1")
            bridge_types = [line.split()[1 if line.lower().startswith("bridge ") else 0].lower() for line in bridges]
            if "snowflake" in bridge_types:
                snowflake_exe = (self._find_exe("lyrebird.exe") or self._find_exe("snowflake-client.exe")
                                 or self._require_exe("lyrebird.exe", "tor"))
                if not snowflake_exe:
                    self.log("[ERROR] Snowflake bridge requires bin\\lyrebird.exe or bin\\snowflake-client.exe.")
                    self.set_disconnected_ui()
                    return
                snowflake_exe = os.path.relpath(snowflake_exe, os.getcwd()).replace("\\", "/")
                torrc_lines.append(f"ClientTransportPlugin snowflake exec {snowflake_exe}")
            for b in bridges:
                if not b.lower().startswith("bridge "):
                    b = "Bridge " + b
                torrc_lines.append(b)

        fd, torrc_path = tempfile.mkstemp(suffix=".torrc", text=True)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(torrc_lines) + "\n")
        self.temp_files.append(torrc_path)

        # بستن خودکار هر نمونه باقیمانده tor.exe قبل از شروع تا پورت 9050 درگیر نباشد
        # Do not terminate Tor Browser or another application's Tor instance.
        time.sleep(0.3)

        try:
            self.log("[Tor] Starting Tor daemon (with persistent cache)...")
            self.tor_process = self._launch_process(
                [tor_exe, "-f", torrc_path],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", creationflags=CREATE_NO_WINDOW
            )
            bootstrapped = False
            for line in self.tor_process.stdout:
                if self.cancel_requested:
                    break
                line = line.strip()
                if line:
                    self.log(f"[Tor] {line}")
                if not bootstrapped and "Bootstrapped 100%" in line:
                    bootstrapped = True
                    self.log("[Tor] Bootstrapped 100%! Routing traffic...")
                    def drain_tor_output(tor_process):
                        for tor_line in tor_process.stdout:
                            if tor_line.strip():
                                self.log(f"[Tor] {tor_line.strip()}")

                    threading.Thread(target=drain_tor_output, args=(self.tor_process,), daemon=True).start()
                    if prof.get("use_tun", True) and self._require_exe("sing-box.exe", "singbox"):
                        self.log("[Tor check] Testing Tor before starting the tunnel...")
                        self._diagnose_tor(stage="before tunnel", wait=True)
                        if self.cancel_requested:
                            return
                        proxy_prof = {
                            "protocol": "SOCKS5",
                            "server": "127.0.0.1",
                            "port": "9050",
                            "username": "",
                            "password": "",
                        }
                        self.active_proxy_mode = "tun"
                        self._connect_proxy_tun(proxy_prof)
                        return
                    else:
                        if getattr(self, "emergency_active", False):
                            self._stop_tor_completely()
                            self._cleanup_temp_files()
                            self.fail_connect("Emergency Tor TUN unavailable; System Proxy fallback is disabled.")
                            return
                        self.active_proxy_mode = "system"
                        self._connect_tor_system_proxy()
                        return

            if not self.cancel_requested and not bootstrapped:
                self.log("[ERROR] Tor process exited before reaching 100% bootstrap.")
                self._cleanup_temp_files()
                self.set_disconnected_ui()
        except Exception as e:
            self.log(f"[ERROR] Failed to start Tor: {e}")
            self._cleanup_temp_files()
            self.set_disconnected_ui()

    def _connect_openvpn(self, prof):
        exe_path = self._require_exe(
            "openvpn.exe",
            "openvpn",
            [r"C:\Program Files\OpenVPN\bin\openvpn.exe", r"C:\Program Files (x86)\OpenVPN\bin\openvpn.exe"],
        )
        if not exe_path:
            self.log("[ERROR] openvpn.exe not found! Install OpenVPN Community or place it in bin/.")
            self.set_disconnected_ui()
            return

        cmd = [
            exe_path,
            "--config", prof["ovpn_path"],
            "--sndbuf", "524288",
            "--rcvbuf", "524288",
            "--mssfix", "1220",
        ]
        if prof["username"] and prof["password"]:
            fd, auth_path = tempfile.mkstemp(suffix=".txt", text=True)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(f"{prof['username']}\n{prof['password']}\n")
            self.temp_files.append(auth_path)
            cmd.extend(["--auth-user-pass", auth_path])

        try:
            self.active_process = self._launch_process(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", creationflags=CREATE_NO_WINDOW
            )
            for line in self.active_process.stdout:
                if self.cancel_requested:
                    break
                line = line.strip()
                if line:
                    self.log(line)
                if "Initialization Sequence Completed" in line:
                    self._activate_post_connect_protections()
                    self.log("[SUCCESS] OpenVPN Connected!")
                    self.set_connected_ui()
            if not self.cancel_requested and not self.is_disconnecting:
                self.log("[INFO] OpenVPN process ended.")
                if not self.ks_manager.active:
                    self.leak_manager.disable_protection()
                self._cleanup_temp_files()
                self.set_disconnected_ui()
        except Exception as e:
            self.log(f"[ERROR] Failed to start OpenVPN: {e}")
            self._stop_active_process(force=True)
            if not self.ks_manager.active:
                self.leak_manager.disable_protection()
            self._cleanup_temp_files()
            self.set_disconnected_ui()

    def _connect_system_proxy(self, prof):
        try:
            prefix = "socks=" if prof["protocol"] == "SOCKS5" else ""
            proxy_str = f"{prefix}{prof['server']}:{prof['port']}"
            set_windows_system_proxy(True, proxy_str)
            self.active_proxy_mode = "system"
            self.log(f"[SUCCESS] Windows System Proxy set to {proxy_str}")
            self.set_connected_ui()
        except Exception as e:
            self.log(f"[ERROR] Failed to set System Proxy: {e}")
            self.set_disconnected_ui()

    def _connect_tor_system_proxy(self):
        config = {
            "log": {"level": "info", "timestamp": True},
            "inbounds": [{"type": "http", "tag": "http-in", "listen": "127.0.0.1", "listen_port": 18080}],
            "outbounds": [{"type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": 9050}],
            "route": {"final": "proxy"},
        }
        fd, cfg_path = tempfile.mkstemp(suffix=".json", text=True)
        with os.fdopen(fd, "w", encoding="utf-8") as config_file:
            json.dump(config, config_file, indent=2)
        self.temp_files.append(cfg_path)
        self._run_singbox(cfg_path)

    def _services_mode(self):
        return not getattr(self, "emergency_active", False) and self.settings.get("route_mode", "full") == "services"

    def _domestic_list(self):
        """The opt-in Iran-direct list (downloaded, cached 24 h; bundled domains-only list as fallback)."""
        from tapik_bridge import regions
        data = regions.load(os.path.join(APP_DIR, "regions"), log=self.log)
        self.log(f"[Iran direct] On: domestic sites go direct, everything else through the VPN "
                 f"({regions.summary(data)}). Your ISP sees the domestic traffic.")
        return data

    def _region_status(self):
        try:
            from tapik_bridge import regions
            path = os.path.join(APP_DIR, "regions", regions.NAME)
            data = regions.load_file(path) if os.path.exists(path) else regions.load_file(regions.SEED)
            return "List: " + regions.summary(data) + ("" if os.path.exists(path) else " (bundled; updated on connect)")
        except Exception as error:
            return f"List: unavailable ({error})"

    def _apply_route_policy(self, config, bypass_ips=(), ipv6_ok=True, proxy_tag="proxy"):
        """Common sing-box routing for Tapik Bridge, links and proxies in TUN mode:
        sniff + DNS hijack, VPN server bypass (no loop), QUIC, IPv6, update bypass and
        the "selected services only" mode."""
        route = config.setdefault("route", {})
        route["auto_detect_interface"] = True
        outbounds = config.setdefault("outbounds", [])
        if not any(o.get("tag") == "direct" for o in outbounds):
            outbounds.append({"type": "direct", "tag": "direct"})
        rest = [r for r in route.get("rules", [])
                if r.get("action") not in ("sniff", "hijack-dns") and r.get("protocol") != "dns"]
        head = [{"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"},
                {"port": 53, "action": "hijack-dns"}]
        bypass = [ip + ("/128" if ":" in ip else "/32") for ip in bypass_ips if ip]
        if bypass:
            config["inbounds"][0]["route_exclude_address"] = bypass
            head.append({"ip_cidr": bypass, "outbound": "direct"})
        block_quic = self.settings.get("block_quic", True)
        dns = config.setdefault("dns", {})
        servers = dns.setdefault("servers", [])
        if not any(sv.get("tag") == "direct-doh" for sv in servers):
            # Direct DNS over HTTPS: port 53 on Wi-Fi/LAN may be closed by Anti-Leak.
            servers.append({"type": "https", "tag": "direct-doh", "server": "1.1.1.1", "server_port": 443})
        dns_rules = dns.setdefault("rules", [])
        if self._services_mode():
            groups = self.settings.get("services", DEFAULT_SERVICES)
            custom = self.settings.get("services_custom", [])
            match = services_match(groups, list(custom) + IP_CHECK_DOMAINS + IP_CHECK_CIDRS)
            if not match:
                self.log("[Services] No service selected; everything goes direct.")
            else:
                if "domain_suffix" in match:
                    # Selected services get a fake address at once (no DNS round trip through the
                    # tunnel, nothing for the ISP to poison); sing-box maps it back to the name and
                    # the bridge resolves the real address itself.
                    servers.append({"type": "fakeip", "tag": "fakeip", "inet4_range": FAKEIP_RANGE})
                    dns_rules[:0] = [
                        {"domain_suffix": match["domain_suffix"], "query_type": ["A"],
                         "server": "fakeip", "rewrite_ttl": 1},
                        {"domain_suffix": match["domain_suffix"], "action": "predefined", "rcode": "NOERROR"},
                    ]
                    match = dict(match, ip_cidr=list(match.get("ip_cidr", [])) + [FAKEIP_RANGE])
                    self.fakeip_used = True
                if block_quic:
                    head.append(dict(match, network="udp", port=443, action="reject"))
                if not ipv6_ok:
                    head.append(dict(match, ip_version=6, action="reject"))
                head.append(dict(match, outbound=proxy_tag))
            # Other sites: plain DNS of the normal internet connection, sent by sing-box itself
            # outside the TUN. (The "local" system resolver would come back into the TUN: a DNS loop.)
            isp_dns = physical_dns_servers()
            direct_dns = isp_dns[0] if isp_dns else "8.8.8.8"
            servers.append({"type": "udp", "tag": "direct-dns", "server": direct_dns, "server_port": 53})
            dns["final"] = "direct-dns"
            route["default_domain_resolver"] = "direct-dns"
            route["final"] = "direct"
            if not physical_has_ipv6():
                # No IPv6 on this connection: answer only IPv4, otherwise browsers try the IPv6
                # address first, it fails, and pages load only after several refreshes.
                dns["strategy"] = "ipv4_only"
                head.append({"ip_version": 6, "action": "reject"})
                self.log("[Services] Your connection has no IPv6: sites are reached over IPv4.")
            self.log(f"[Services] DNS for other sites: {direct_dns}"
                     + (" (your connection's DNS)" if isp_dns else " (no DNS found on the adapter)")
                     + "; selected services are resolved by the bridge server.")
            names = ", ".join(SERVICE_GROUPS[g]["title"].split(":")[0] for g in groups if g in SERVICE_GROUPS)
            self.log(f"[Services] Only these go through the VPN: {names or '-'}"
                     + (f" + {len(custom)} custom" if custom else "") + "; everything else is direct.")
        else:
            native_bridge = (getattr(self, "active_protocol", None) == "Tapik Bridge"
                             and any(o.get("type") == "socks" and o.get("server") == "127.0.0.1"
                                     for o in outbounds))
            if native_bridge:
                # Match selected-services' working path: resolve names on the bridge,
                # not via physical DNS or a separate DoH connection from Windows.
                fake = {"type": "fakeip", "tag": "full-fakeip", "inet4_range": FAKEIP_RANGE}
                if ipv6_ok:
                    fake["inet6_range"] = "fc00::/18"
                servers.append(fake)
                queries = ["A", "AAAA"] if ipv6_ok else ["A"]
                dns_rules[:0] = [{"query_type": queries, "server": "full-fakeip", "rewrite_ttl": 1}]
                if not ipv6_ok:
                    dns_rules.insert(1, {"query_type": ["AAAA"], "action": "predefined", "rcode": "NOERROR"})
                self.fakeip_used = True
                self.log("[DNS] Full-system bridge: names resolved by the bridge, with local FakeIP answers.")
            if block_quic:
                # QUIC (HTTP/3 over UDP) through a TCP tunnel wastes traffic and is slow; browsers fall back to TCP.
                head.append({"network": "udp", "port": 443, "action": "reject"})
            if not ipv6_ok:
                # The server has no IPv6: refuse IPv6 at once so apps switch to IPv4 immediately.
                head.append({"ip_version": 6, "action": "reject"})
            if not getattr(self, "emergency_active", False) and self.settings.get("bypass_updates", True):
                head.append({"domain_suffix": UPDATE_DOMAINS, "outbound": "direct"})
                dns_rules.insert(0, {"domain_suffix": UPDATE_DOMAINS, "server": "direct-doh"})
                self.log("[Traffic] Windows Update / Store / OneDrive / game & browser downloads go direct (not via VPN).")
            self.domestic_used = False
            if not getattr(self, "emergency_active", False) and self.settings.get("iran_direct", False):
                domestic = self._domestic_list()
                direct = {}
                if domestic["domains"]:
                    direct["domain_suffix"] = domestic["domains"]
                    isp_dns = physical_dns_servers()
                    if not any(sv.get("tag") == "direct-dns" for sv in servers):
                        servers.append({"type": "udp", "tag": "direct-dns",
                                        "server": isp_dns[0] if isp_dns else "8.8.8.8", "server_port": 53})
                    # Only domestic names are asked from the ISP's DNS; every other name stays in the tunnel.
                    dns_rules.insert(0, {"domain_suffix": domestic["domains"], "server": "direct-dns"})
                if domestic["cidrs"]:
                    direct["ip_cidr"] = domestic["cidrs"]
                if direct:
                    head.append(dict(direct, outbound="direct"))
                    self.domestic_used = True
        route["rules"] = head + rest
        return config

    def _inject_split_tunneling(self, config: dict):
        if getattr(self, "emergency_active", False):
            return config
        mode = self.settings.get("split_mode", "Off")
        apps = self.settings.get("split_apps", [])
        if mode == "Off" or not apps:
            return config

        route = config.setdefault("route", {})
        rules = route.setdefault("rules", [])
        proxy_tag = "proxy"
        for ob in config.get("outbounds", []):
            if ob.get("type") not in ("direct", "block", "dns"):
                proxy_tag = ob.get("tag", "proxy")
                break

        if mode.startswith(("Whitelist", "Blacklist")):
            if not any(o.get("tag") == "direct" for o in config.get("outbounds", [])):
                config.setdefault("outbounds", []).append({"type": "direct", "tag": "direct"})
        if mode.startswith("Whitelist"):
            rules.append({"process_name": apps, "outbound": proxy_tag})
            route["final"] = "direct"
            self.log(f"[SplitTunnel] Whitelist active for: {', '.join(apps)}")
            self.log("[SplitTunnel WARNING] Other applications can bypass the proxy; this is not full-system protection.")
        elif mode.startswith("Blacklist"):
            rules.insert(0, {"process_name": apps, "outbound": "direct"})
            route["final"] = proxy_tag
            self.log(f"[SplitTunnel] Blacklist active (excluded): {', '.join(apps)}")
        return config

    def _connect_proxy_tun(self, prof):
        outbound = {
            "type": "socks" if prof["protocol"] == "SOCKS5" else "http",
            "tag": "proxy",
            "server": prof["server"],
            "server_port": int(prof["port"]),
        }
        if prof["username"]:
            outbound["username"] = prof["username"]
            outbound["password"] = prof["password"]

        experimental_tor_fakeip = (not getattr(self, "emergency_active", False) and self.active_protocol == "Tor Network"
                                   and self.settings.get("experimental_tor_fakeip", False))
        if experimental_tor_fakeip:
            self.log("[WARNING] Experimental Tor FakeIP enabled. Bootstrap DNS may use 1.1.1.1 directly; DNS, IPv6 and WebRTC leak protection is unverified.")
        config = build_singbox_config_from_outbound(outbound, experimental_tor_fakeip=experimental_tor_fakeip)
        if self.active_protocol != "Tor Network":
            config = self._apply_route_policy(config, bypass_ips=self.current_server_ips)
        config = self._inject_split_tunneling(config)
        fd, cfg_path = tempfile.mkstemp(suffix=".json", text=True)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(config, f, indent=2)
        self.temp_files.append(cfg_path)
        self.active_proxy_mode = "tun"
        self._run_singbox(cfg_path)

    def _connect_proxy_link(self, prof):
        try:
            if prof["protocol"] == "WireGuard":
                from tapik_bridge.wgprep import doh_resolver, prepare
                # Safe MTU/keepalive and a DoH-resolved Endpoint for this connection; the saved profile is unchanged.
                conf, notes = prepare(prof.get("wg_conf", ""), resolve=doh_resolver())
                for note in notes:
                    self.log(f"[WireGuard] {note}")
                outbound = parse_wireguard_conf(conf, tag="proxy")
            else:
                outbound = parse_proxy_link(prof.get("proxy_link", ""))
            bypass = list(self.current_server_ips)
            if is_endpoint(outbound):
                for host in wireguard_peer_hosts(outbound):
                    bypass += [ip for ip in resolve_host_ips(host) if ip not in bypass]
            config = build_singbox_config_from_outbound(outbound)
            if is_endpoint(outbound):
                config["inbounds"][0]["address"].append("fdfe:dcba:9876::1/126")
            config = self._apply_route_policy(config, bypass_ips=bypass)
            config = self._inject_split_tunneling(config)
            config = place_endpoints(config)
            fd, cfg_path = tempfile.mkstemp(suffix=".json", text=True)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(config, f, indent=2)
            self.temp_files.append(cfg_path)
            self.active_proxy_mode = "tun"
            if is_endpoint(outbound):
                peer = (outbound.get("peers") or [{}])[0]
                self.log(f"[WireGuard] {peer.get('address')}:{peer.get('port')} as {', '.join(outbound.get('address', []))}")
            else:
                self.log(f"[LinkParser] Parsed {outbound['type'].upper()} -> {outbound['server']}:{outbound['server_port']}")
            self._run_singbox(cfg_path)
        except Exception as e:
            self.log(f"[ERROR] Link connection failed: {e}")
            self.set_disconnected_ui()

    def _connect_bridge(self, prof):
        """Tapik Bridge: local SOCKS5 (in this process) -> WebSocket/TLS -> remote bridge server."""
        if has_named_egress(prof):
            self.log("[ERROR] Named upstream cannot use the ordinary Bridge connector.")
            return
        server, port = prof["server"], int(prof["port"])
        ips = self.current_server_ips
        if not ips:
            self.fail_connect(f"Bridge: cannot resolve {server}")
            return
        dns_mode = prof.get("bridge_smart_dns", "inherit")
        if dns_mode not in ("inherit", "on", "off") or (dns_mode != "inherit" and (
                prof.get("bridge_transport", "tapik") != "tapik" or not prof.get("bridge_tls", True))):
            self.fail_connect("Smart DNS selection requires Tapik transport, TLS and a valid choice.")
            return
        client = BridgeClient(
            server, port, prof["username"], prof["password"],
            use_tls=prof.get("bridge_tls", True), domain=prof.get("bridge_domain", ""),
            sni=prof.get("bridge_sni", ""),
            path=prof.get("bridge_path") or "/", connect_host=ips[0],
            listen_port=BRIDGE_LOCAL_PORT, known_hosts_path=BRIDGE_KNOWN_HOSTS_FILE, log=self.log,
            client_platform="windows", client_version=CLIENT_VERSION,
            device_id=self.settings.get("device_id", ""), device_name=platform.node()[:60],
            block_quic=self.settings.get("block_quic", True), tls_fragment=prof.get("bridge_fragment", ""),
            smart_dns_mode=dns_mode,
        )
        try:
            self.log(f"[Bridge] Logging in to {server}:{port} as {prof['username']} ...")
            from tapik_bridge.client_route_catalog import account
            info = client.test()
            if client.use_tls:
                client.verified_account_snapshot = account(info)
            self.log(f"[Bridge] Account: {client.describe_account()}")
            update = client.available_update()
            if update:
                latest, mandatory, notes = update
                self.log(f"[Update] Version {latest} is available on the bridge (this is {CLIENT_VERSION})."
                         + (" It is REQUIRED to connect." if mandatory else ""))
                self.after(0, lambda: self._offer_update(prof, latest, mandatory, notes))
                if mandatory:
                    self.set_disconnected_ui("UPDATE REQUIRED")
                    return
            if self.cancel_requested:
                return
            self.bridge_meta = (ips[0], client.server_has_ipv6)
            transport = prof.get("bridge_transport", "tapik")
            if transport in ("vless", "trojan", "wireguard"):
                if not prof.get("use_tun", True):
                    self.log(f"[Bridge] {transport.upper()} transport needs TUN mode; using the Tapik protocol for System Proxy.")
                elif transport == "wireguard" and self._connect_bridge_wireguard(prof, client, ips):
                    return
                elif transport != "wireguard" and self._connect_bridge_standard(prof, client, ips, transport):
                    return
            try:
                local_port = client.start()
            except BridgeError:
                client.listen_port = 0
                local_port = client.start()
        except (BridgeError, ValueError) as error:
            self.fail_connect(f"Bridge: {error}")
            return
        self.bridge_client = client
        if self.cancel_requested:
            self._stop_bridge()
            return
        self.log(f"[Bridge] Local SOCKS5 proxy on 127.0.0.1:{local_port}")
        if client.wait_ready(timeout=client.connect_timeout + 2):
            self.log("[Bridge] Tunnel connection to the bridge is open.")
        elif client.use_mux:
            self._stop_bridge()
            self.fail_connect("Bridge did not answer before the tunnel was enabled. Check the server and try again.")
            return
        if self.cancel_requested:
            self._stop_bridge()
            return

        if not prof.get("use_tun", True):
            try:
                set_windows_system_proxy(True, f"socks=127.0.0.1:{local_port}")
                self.active_proxy_mode = "system"
                self.log("[SUCCESS] Windows System Proxy set to the bridge.")
                self.log("[WARNING] System Proxy covers only proxy-aware apps; use TUN so every app, DNS and UDP exit from the bridge.")
                self.set_connected_ui()
            except Exception as error:
                self.log(f"[ERROR] Failed to set System Proxy: {error}")
                self.set_disconnected_ui()
            return

        try:
            outbound = {"type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": local_port}
            config = build_singbox_config_from_outbound(outbound)
            # Capture IPv6 too, so no traffic leaves outside the bridge (exit location = bridge location).
            config["inbounds"][0]["address"].append("fdfe:dcba:9876::1/126")
            if not client.server_has_ipv6:
                self.log("[Bridge] The bridge server has no IPv6; IPv6 connections are refused locally (apps use IPv4).")
            else:
                self.log("[Bridge] The bridge server has IPv6: IPv6 traffic also goes through the bridge.")
            # The bridge connection itself must leave through the physical adapter, not the tunnel.
            config = self._apply_route_policy(config, bypass_ips=ips, ipv6_ok=client.server_has_ipv6)
            config = self._inject_split_tunneling(config)
            fd, cfg_path = tempfile.mkstemp(suffix=".json", text=True)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(config, f, indent=2)
            self.temp_files.append(cfg_path)
            self.active_proxy_mode = "tun"
            self._run_singbox(cfg_path)
        except Exception as error:
            self.log(f"[ERROR] Bridge TUN setup failed: {error}")
            self._cleanup_temp_files()
            self.set_disconnected_ui()

    def _connect_bridge_wireguard(self, prof, client, ips):
        """Tapik Bridge through its WireGuard server (UDP). Keys come with the login. False = use Tapik."""
        info = (client.account_info.get("transports") or {}).get("wireguard")
        if not info:
            self.log("[Bridge] WireGuard is off on this bridge (or the server is older); using the Tapik protocol.")
            return False
        endpoint = {
            "type": "wireguard", "tag": "proxy", "system": False, "mtu": int(info.get("mtu") or 1408),
            "address": [info["address"] + "/32"], "private_key": info["private_key"],
            "peers": [{"address": ips[0], "port": int(info["port"]), "public_key": info["public_key"],
                       "allowed_ips": ["0.0.0.0/0", "::/0"], "persistent_keepalive_interval": 25}],
        }
        try:
            config = build_singbox_config_from_outbound(endpoint)
            config["inbounds"][0]["address"].append("fdfe:dcba:9876::1/126")
            config = self._apply_route_policy(config, bypass_ips=ips, ipv6_ok=client.server_has_ipv6)
            config = self._inject_split_tunneling(config)
            config = place_endpoints(config)
            fd, cfg_path = tempfile.mkstemp(suffix=".json", text=True)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(config, f, indent=2)
            self.temp_files.append(cfg_path)
            self.active_proxy_mode = "tun"
            self.log(f"[Bridge] Transport: WireGuard (UDP port {info['port']}, address {info['address']}). "
                     "If it does not connect, the UDP port may be blocked: use Tapik, VLESS or Trojan.")
            self._run_singbox(cfg_path)
        except Exception as error:
            self.log(f"[ERROR] Bridge WireGuard setup failed: {error}")
            self._cleanup_temp_files()
            self.set_disconnected_ui()
        return True

    def _connect_bridge_standard(self, prof, client, ips, transport):
        """Tapik Bridge through sing-box's own VLESS or Trojan (WebSocket + TLS + smux) outbound.
        The Tapik login above already checked the account. Returns False to fall back to Tapik."""
        info = client.account_info.get("transports") or {}
        if not info:
            self.log("[Bridge] This bridge server is older and has no VLESS/Trojan; using the Tapik protocol.")
            return False
        if not info.get(transport):
            self.log(f"[Bridge] {transport.upper()} is turned off on this bridge; using the Tapik protocol.")
            return False
        port = int(prof["port"])
        outbound = {"type": transport, "tag": "proxy", "server": ips[0], "server_port": port}
        if transport == "vless":
            outbound["uuid"] = info.get("uuid") or vless_uuid(prof["username"], prof["password"])
        else:
            outbound["password"] = f"{prof['username']}:{prof['password']}"
        host = prof.get("bridge_domain") or info.get("cert_name") or prof["server"]
        if prof.get("bridge_tls", True):
            tls = {"enabled": True, "alpn": ["http/1.1"]}
            domain = prof.get("bridge_domain", "")
            if domain:
                tls["server_name"] = domain
            else:
                der = client.peer_cert_der
                sni = prof.get("bridge_sni", "")
                if der and info.get("cert_name") and not sni and b"\x06\x03\x55\x1d\x11" in der:
                    # Pin the exact certificate the Tapik login just verified (known_hosts fingerprint).
                    fd, pem_path = tempfile.mkstemp(suffix=".pem", text=True)
                    with os.fdopen(fd, "w", encoding="ascii") as f:
                        f.write(der_to_pem(der))
                    self.temp_files.append(pem_path)
                    tls["certificate_path"] = pem_path
                    tls["server_name"] = info["cert_name"]
                else:
                    tls["insecure"] = True
                    tls["server_name"] = sni or info.get("cert_name") or "localhost"
                    self.log("[Bridge WARNING] sing-box cannot pin this certificate"
                             + (" with a custom SNI" if sni else " (old certificate: regenerate it in the bridge panel)")
                             + "; TLS is encrypted but not verified for this transport.")
            outbound["tls"] = tls
        outbound["transport"] = {"type": "ws", "path": info.get("ws_path") or "/tapik", "headers": {"Host": host}}
        outbound["multiplex"] = {"enabled": True, "protocol": "smux", "max_streams": 32}
        try:
            config = build_singbox_config_from_outbound(outbound)
            config["inbounds"][0]["address"].append("fdfe:dcba:9876::1/126")
            config = self._apply_route_policy(config, bypass_ips=ips, ipv6_ok=client.server_has_ipv6)
            config = self._inject_split_tunneling(config)
            fd, cfg_path = tempfile.mkstemp(suffix=".json", text=True)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(config, f, indent=2)
            self.temp_files.append(cfg_path)
            self.active_proxy_mode = "tun"
            self.log(f"[Bridge] Transport: {transport.upper()} over WebSocket{' + TLS' if 'tls' in outbound else ''} "
                     f"(path {outbound['transport']['path']}), multiplexed.")
            self._run_singbox(cfg_path)
        except Exception as error:
            self.log(f"[ERROR] Bridge {transport.upper()} setup failed: {error}")
            self._cleanup_temp_files()
            self.set_disconnected_ui()
        return True

    # ------------------------------------------------------------ updates from GitHub
    def check_github_update(self, silent=False):
        """Look for a newer release in the GitHub repository (downloads/latest.json) and install it."""
        if getattr(self, "_update_busy", False) or getattr(self, "direct_smart_dns_running", False):
            return
        self._update_busy = True
        self.btn_updates.configure(state="disabled", text="Checking...")

        def _done():
            self._update_busy = False
            self.btn_updates.configure(state="normal", text="Check for updates")

        def _check():
            try:
                manifest = github_update.fetch_latest()
            except github_update.UpdateError as error:
                self.log(f"[Update] {error}")
                if not silent:
                    self.after(0, lambda: messagebox.showwarning(
                        "Updates", "GitHub در دسترس نیست. بعد از اتصال VPN دوباره امتحان کنید.\n\n" + str(error)[:400]))
                self.after(0, _done)
                return
            entry = github_update.newer(manifest, CLIENT_VERSION, "windows")
            if entry is None:
                self.log(f"[Update] This is the latest version ({CLIENT_VERSION}).")
                if not silent:
                    self.after(0, lambda: messagebox.showinfo("Updates", f"نسخهٔ فعلی ({CLIENT_VERSION}) آخرین نسخه است."))
                self.after(0, _done)
                return
            self.log(f"[Update] Version {manifest['version']} is available on GitHub.")
            self.after(0, lambda: self._offer_github_update(manifest, entry, _done))

        threading.Thread(target=_check, daemon=True).start()

    def _offer_github_update(self, manifest, entry, done):
        if getattr(self, "direct_smart_dns_running", False):
            done()
            return
        notes = manifest.get("notes") or ""
        text = (f"نسخهٔ جدید {manifest['version']} در GitHub منتشر شده است (نسخهٔ فعلی: {CLIENT_VERSION}).\n"
                + (f"\n{notes[:600]}\n" if notes else "") + "\nاکنون دانلود و نصب شود؟")
        if not messagebox.askyesno("Update available", text):
            done()
            return
        self.btn_updates.configure(text="Downloading...")

        def _download():
            last = [-1]

            def progress(got, total):
                if total and got * 10 // total != last[0]:
                    last[0] = got * 10 // total
                    self.log(f"[Update] {got * 100 // total}%")
            try:
                path = github_update.download(manifest, entry, os.path.join(APP_DIR, UPDATES_DIR), progress)
                written = apply_windows_update(path, APP_DIR)
            except (github_update.UpdateError, OSError, ValueError) as error:
                message = str(error)
                self.log(f"[Update ERROR] {message}")
                self.after(0, lambda: messagebox.showerror("Update failed", message))
                self.after(0, done)
                return
            self.log(f"[Update] Installed {manifest['version']} from GitHub ({len(written)} files, SHA-256 verified).")
            if os.path.exists(os.path.join(APP_DIR, "requirements.txt")):
                run_hidden([sys.executable, "-m", "pip", "install", "-q", "-r", os.path.join(APP_DIR, "requirements.txt")])
            self.after(0, done)
            self.after(0, self._ask_restart, manifest["version"])

        threading.Thread(target=_download, daemon=True).start()

    def _offer_update(self, prof, latest, mandatory, notes):
        if getattr(self, "direct_smart_dns_running", False):
            return
        text = (f"نسخهٔ جدید {latest} روی بریج منتشر شده است (نسخهٔ فعلی: {CLIENT_VERSION}).\n"
                + ("بدون به‌روزرسانی امکان اتصال وجود ندارد.\n" if mandatory else "")
                + (f"\n{notes}\n" if notes else "")
                + "\nاکنون از بریج دانلود و نصب شود؟")
        if not messagebox.askyesno("Update available", text):
            return
        self.log(f"[Update] Downloading {latest} from the bridge...")
        if getattr(self, "direct_smart_dns_running", False):
            return
        self._bridge_update_busy = True
        def work():
            try:
                self._download_update(prof)
            finally:
                self._bridge_update_busy = False
        threading.Thread(target=work, daemon=True).start()

    def _download_update(self, prof):
        if getattr(self, "direct_smart_dns_running", False):
            return
        server = prof["server"]
        ips = resolve_host_ips(server)
        client = BridgeClient(
            server, int(prof["port"]), prof["username"], prof["password"],
            use_tls=prof.get("bridge_tls", True), domain=prof.get("bridge_domain", ""),
            sni=prof.get("bridge_sni", ""),
            path=prof.get("bridge_path") or "/", connect_host=ips[0] if ips else None,
            known_hosts_path=BRIDGE_KNOWN_HOSTS_FILE, log=self.log,
            client_platform="windows", client_version=CLIENT_VERSION,
        )
        last = [0]

        def progress(done, total):
            if total and done * 10 // total != last[0]:
                last[0] = done * 10 // total
                self.log(f"[Update] {done * 100 // total}%")

        try:
            path, header = client.download_update(UPDATES_DIR, progress)
            written = apply_windows_update(path, os.getcwd())
        except (BridgeError, OSError, ValueError) as error:
            message = str(error)
            self.log(f"[Update ERROR] {message}")
            self.after(0, lambda: messagebox.showerror("Update failed", message))
            return
        self.log(f"[Update] Installed {header.get('version')} ({len(written)} files, SHA-256 verified).")
        if os.path.exists("requirements.txt"):
            run_hidden([sys.executable, "-m", "pip", "install", "-q", "-r", "requirements.txt"])
        self.after(0, self._ask_restart, header.get("version"))

    def _ask_restart(self, version):
        if self.is_connected or self.is_connecting:
            messagebox.showinfo("Updated", f"نسخهٔ {version} نصب شد. پس از قطع اتصال، برنامه را دوباره اجرا کنید.")
            return
        if messagebox.askyesno("Updated", f"نسخهٔ {version} نصب شد. برنامه اکنون دوباره اجرا شود؟"):
            try:
                self.tray.stop()
            except Exception:
                pass
            self.destroy()
            os.execv(sys.executable, [sys.executable] + sys.argv)

    def _stop_bridge(self):
        client, self.bridge_client = self.bridge_client, None
        if client is not None:
            client.stop()
            self.log(f"[Bridge] Stopped (sent {self._fmt_bytes(client.bytes_up)}, received {self._fmt_bytes(client.bytes_down)}).")

    def _connect_singbox_json(self, json_path):
        try:
            with open(json_path, "r", encoding="utf-8") as f:
                config = json.load(f)
            config = self._inject_split_tunneling(config)
            fd, cfg_path = tempfile.mkstemp(suffix=".json", text=True)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(config, f, indent=2)
            self.temp_files.append(cfg_path)
            self._run_singbox(cfg_path)
        except Exception as e:
            self.log(f"[ERROR] Invalid Sing-box JSON: {e}")
            self.set_disconnected_ui()

    def _diagnose_tor(self, stage="after tunnel", wait=False):
        def check_dns():
            query = bytes.fromhex("123401000001000000000000076578616d706c6503636f6d0000010001")
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns_socket:
                    dns_socket.settimeout(15)
                    dns_socket.sendto(query, ("127.0.0.1", 9053))
                    response, _ = dns_socket.recvfrom(4096)
                if len(response) < 12 or response[:2] != query[:2]:
                    raise ValueError("invalid DNS response")
                response_code = response[3] & 15
                answers = int.from_bytes(response[6:8], "big")
                if response_code or not answers:
                    raise ValueError(f"DNS response code {response_code}, answers {answers}")
                self.log(f"[Tor check] {stage}: DNS resolution succeeded through Tor.")
            except (OSError, ValueError) as error:
                self.log(f"[Tor check] {stage}: DNS resolution failed: {error}")

        def check_socks():
            def receive_exact(sock, length):
                data = b""
                while len(data) < length:
                    chunk = sock.recv(length - len(data))
                    if not chunk:
                        raise OSError("SOCKS connection closed")
                    data += chunk
                return data

            try:
                with socket.create_connection(("127.0.0.1", 9050), timeout=20) as sock:
                    sock.settimeout(20)
                    sock.sendall(b"\x05\x01\x00")
                    if receive_exact(sock, 2) != b"\x05\x00":
                        raise OSError("SOCKS authentication failed")
                    host = b"check.torproject.org"
                    sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + b"\x00\x50")
                    header = receive_exact(sock, 4)
                    if header[0] != 5 or header[1] != 0:
                        raise OSError(f"SOCKS connection failed (code {header[1]})")
                    address_length = {1: 4, 4: 16}.get(header[3])
                    if header[3] == 3:
                        address_length = receive_exact(sock, 1)[0]
                    if address_length is None:
                        raise OSError("invalid SOCKS address type")
                    receive_exact(sock, address_length + 2)
                    sock.sendall(b"HEAD / HTTP/1.1\r\nHost: check.torproject.org\r\nConnection: close\r\n\r\n")
                    status_line = b""
                    while b"\r\n" not in status_line and len(status_line) < 1024:
                        chunk = sock.recv(256)
                        if not chunk:
                            break
                        status_line += chunk
                    status = status_line.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
                    if not status.startswith("HTTP/"):
                        raise OSError("invalid HTTP response")
                    self.log(f"[Tor check] {stage}: SOCKS request succeeded: {status}")
            except (OSError, ValueError) as error:
                self.log(f"[Tor check] {stage}: SOCKS request failed: {error}")

        checks = [threading.Thread(target=check_dns, daemon=True), threading.Thread(target=check_socks, daemon=True)]
        for check in checks:
            check.start()
        if wait:
            for check in checks:
                check.join(timeout=25)

    def _run_singbox(self, config_path):
        exe_path = self._require_exe("sing-box.exe", "singbox")
        problem = None
        if not exe_path:
            problem = "sing-box.exe not found. Run run.bat again, or put sing-box.exe inside the bin folder."
        elif self.active_proxy_mode == "tun" and not is_admin():
            problem = "Whole system / TUN mode needs Administrator rights. Close TapikVPN and start it with run.bat."
        if problem:
            self._end_singbox_session()
            self.fail_connect(problem)
            return

        cmd = [exe_path, "run", "-c", config_path]
        process, started = None, False
        recent = collections.deque(maxlen=3)
        try:
            process = self.active_process = self._launch_process(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", creationflags=CREATE_NO_WINDOW
            )
            try:
                PROCESS_JOB.assign(process)
            except OSError as error:
                self.log(f"[WARNING] sing-box is not tied to this program and may outlive a crash: {error}")
            flood = {"second": 0, "count": 0, "dropped": 0}
            for line in process.stdout:
                # Keep reading until sing-box exits: a full pipe would block sing-box itself.
                if self.cancel_requested or self._stop_requested(process):
                    continue
                line = line.strip()
                if not line or (started and "INFO" in line):
                    continue
                if "ERROR" in line or "FATAL" in line:
                    recent.append(line)
                now = int(time.time())
                if now != flood["second"]:
                    if flood["dropped"]:
                        self.log(f"[sing-box] ... {flood['dropped']} more log lines skipped")
                    flood.update(second=now, count=0, dropped=0)
                flood["count"] += 1
                if flood["count"] > 20:
                    flood["dropped"] += 1
                else:
                    self.log(line)
                if not started and "sing-box started" in line.lower():
                    if self.active_protocol == "Tor Network" and self.active_proxy_mode == "system":
                        set_windows_system_proxy(True, "127.0.0.1:18080")
                        self.log("[WARNING] System proxy does not protect WebRTC or apps that bypass the proxy; DNS or IP addresses may leak.")
                    self._activate_post_connect_protections()
                    started = True
                    if self.cancel_requested:
                        continue
                    self.log("[SUCCESS] Tor system HTTP proxy active on 127.0.0.1:18080." if self.active_protocol == "Tor Network" and self.active_proxy_mode == "system" else "[INFO] Sing-box started; tunnel connectivity and leak protection are not verified.")
                    self.set_connected_ui()
                    if self.active_protocol == "Tor Network":
                        self._diagnose_tor()
            process.wait()
        except Exception as e:
            if self.cancel_requested:
                # The cancel thread also restores the network; protections finished late are removed here.
                self._stop_active_process(force=True)
                self._restore_network()
                return
            stopped = self._end_singbox_session()
            self.fail_connect(f"Connection could not be completed: {e}"
                              + ("" if stopped else "\nsing-box could not be stopped."),
                              "DISCONNECTED" if stopped else "RECOVERY REQUIRED")
            return
        finally:
            if process is not None and process.poll() is not None:
                process.stdout.close()
        if self.cancel_requested:
            self._restore_network()
            return
        if self._stop_requested(process):
            return                                   # disconnect_vpn() does the cleanup and updates the window
        self.log(f"[INFO] Sing-box process ended (exit code {process.returncode}).")
        locked = started and self.ks_manager.active
        self._end_singbox_session(keep_kill_switch=locked)
        if not started:
            self.fail_connect("sing-box stopped before the tunnel was ready."
                              + ("\n" + "\n".join(recent) if recent else ""))
        else:
            self.set_disconnected_ui("DROPPED (KILL SWITCH LOCKED)" if locked else "DISCONNECTED (DROPPED)")

    def _stop_requested(self, process):
        return getattr(self, "stopping_process", None) is process

    def _end_singbox_session(self, keep_kill_switch=False):
        """After a failed or dropped session: no process, no firewall rule, no proxy and no temp file stays."""
        stopped = self._stop_active_process(force=True)
        if self.active_protocol == "Tor Network":
            self._stop_tor_completely()
        if not keep_kill_switch:
            self._restore_network()
        elif self.active_proxy_mode == "system":
            set_windows_system_proxy(False)
            self.active_proxy_mode = None
        self._flush_fakeip_dns()
        self._cleanup_temp_files()
        return stopped

    def _stop_orphans(self):
        """End sing-box processes left by an earlier session of this client (never the Bridge server's)."""
        try:
            stopped, alive = winproc.stop_orphans(self._find_exe("sing-box.exe"), psutil)
        except Exception as error:
            self.log(f"[Recovery ERROR] sing-box check: {error}")
            return
        if stopped:
            self.log(f"[Recovery] Stopped sing-box left by an earlier session (PID {', '.join(map(str, stopped))}).")
        if alive:
            self.log(f"[Recovery ERROR] sing-box is still running (PID {', '.join(map(str, alive))}); "
                     "run TapikVPN as Administrator.")

    def _cleanup_temp_files(self):
        import shutil
        for path in self.temp_files:
            if os.path.exists(path):
                try:
                    if os.path.isdir(path):
                        shutil.rmtree(path, ignore_errors=True)
                    else:
                        os.remove(path)
                except Exception:
                    pass
        self.temp_files.clear()

    def _stop_tor_completely(self):
        tp = getattr(self, "tor_process", None)
        if tp and tp.poll() is None:
            try:
                tp.kill()
            except Exception:
                pass
        self.tor_process = None
        # Do not terminate Tor Browser or another application's Tor instance.

    def _stop_active_process(self, force=False):
        """Stop the connection process. False (and the process is kept for a retry) when it is still running."""
        process = self.active_process
        if process is None:
            return True
        self.stopping_process = process
        if not winproc.stop_process(process, force):
            self.log(f"[ERROR] The connection process (PID {process.pid}) is still running.")
            return False
        if self.active_process is process:
            self.active_process = None
        return True

    def _flush_fakeip_dns(self):
        """Windows may still cache fake addresses of the selected services after disconnecting."""
        if getattr(self, "fakeip_used", False):
            self.fakeip_used = False
            try:
                run_hidden(["ipconfig", "/flushdns"])
            except Exception:
                pass

    def disconnect_vpn(self):
        if getattr(self, "direct_smart_dns_running", False):
            self._cancel_direct_operation()
            return
        if self.active_proxy_mode == LOCAL_MODE:
            self._cancel_named_proxy()
            return
        self.watchdog_stop.set()
        self.log("--- Disconnecting ---")
        stopped = False
        try:
            if self.active_protocol in ("L2TP", "PPTP", "SSTP"):
                run_hidden(["rasdial", VPN_CONN_NAME, "/disconnect"])
            stopped = self._stop_active_process()
            self._stop_tor_completely()
            worker = getattr(self, "connection_worker", None)
            if worker is not None and worker is not threading.current_thread():
                worker.join(timeout=5)
        except Exception as error:
            self.log(f"[Disconnect ERROR] {error}")
        finally:
            restored = self._restore_network() and stopped
            self._flush_fakeip_dns()
            self._cleanup_temp_files()
            self.log("Disconnected." if restored else "Disconnected; network recovery still required.")
            self.is_disconnecting = False
            self.set_disconnected_ui("DISCONNECTED" if restored else "RECOVERY REQUIRED")

    def show_window(self):
        self.deiconify()
        self.lift()
        self.focus_force()

    def on_closing(self):
        if getattr(self, "direct_smart_dns_running", False):
            self.quit_app()
            return
        if self.has_tray and not self.quitting:
            self.withdraw()
            if not getattr(self, "_tray_told", False):
                self._tray_told = True
                self.tray.notify("TapikVPN is still running here (notification area). "
                                 "Right-click the icon to open or exit.")
            return
        self.quit_app()

    def quit_app(self):
        if getattr(self, "quitting", False):
            return
        self.quitting = True
        if getattr(self, "direct_smart_dns_running", False):
            self._cancel_direct_operation()
            self.watchdog_stop.set()
            self.traffic_stop.set()
            self.lbl_status.configure(text="STOPPING DIRECT OPERATION", text_color="#F39C12")
            self.btn_connect.configure(state="disabled")
            def wait_direct():
                worker = getattr(self, "direct_proxy_worker", None)
                if getattr(self, "direct_smart_dns_running", False) or (worker is not None and worker.is_alive()):
                    super(VPNClientApp, self).after(100, wait_direct)
                    return
                try:
                    self.tray.stop()
                except Exception:
                    pass
                self.destroy()
            wait_direct()
            return
        diagnostics = getattr(self, "target_diagnostics_window", None)
        if diagnostics is not None and diagnostics.winfo_exists():
            diagnostics.close()
        self.watchdog_stop.set()
        self.traffic_stop.set()
        try:
            self.tray.stop()
        except Exception:
            pass
        self.withdraw()
        done = threading.Event()

        def _cleanup():
            if self.active_proxy_mode == LOCAL_MODE:
                self.cancel_requested = True
                try:
                    worker = getattr(self, "connection_worker", None)
                    if worker is not None and worker is not threading.current_thread():
                        worker.join(timeout=10)
                    self._stop_bridge()
                finally:
                    done.set()
                return
            # Restore the network (firewall, DNS, proxy, sing-box) before the window goes away.
            try:
                self.cancel_requested = True
                self._stop_tor_completely()
                self._stop_active_process(force=True)
                if self.active_protocol in ("L2TP", "PPTP", "SSTP"):
                    run_hidden(["rasdial", VPN_CONN_NAME, "/disconnect"])
                self._flush_fakeip_dns()
                self._stop_bridge()
                self._cleanup_temp_files()
            except Exception as error:
                if CRASH_WRITER:
                    CRASH_WRITER("error while quitting", type(error), error, error.__traceback__)
            finally:
                self._restore_network()
                done.set()

        need_cleanup = (self.active_process is not None or self.is_connected or self.is_connecting or self.ks_manager.active
                        or self.leak_manager.active or self.active_proxy_mode == "system"
                        or self.ks_manager.policy.saved is not None)
        if not need_cleanup:
            done.set()
        else:
            threading.Thread(target=_cleanup, daemon=True).start()
        deadline = time.time() + 15

        def _wait():
            pending_diagnostic = getattr(self, "target_diagnostics_running", False)
            if (done.is_set() and not pending_diagnostic) or time.time() > deadline:
                self.destroy()
            else:
                super(VPNClientApp, self).after(100, _wait)
        _wait()


if __name__ == "__main__":
    import atexit
    from ctypes import wintypes
    kernel = ctypes.windll.kernel32
    kernel.CreateMutexW.restype = wintypes.HANDLE
    mutex = kernel.CreateMutexW(None, False, "Local\\TapikVPN.Client")
    if not mutex:
        raise OSError("Cannot create the TapikVPN session lock")
    if kernel.GetLastError() == 183:
        kernel.CloseHandle(wintypes.HANDLE(mutex))
        messagebox.showinfo("TapikVPN", "TapikVPN is already running. Open it from the notification area.")
        raise SystemExit(0)
    atexit.register(lambda: kernel.CloseHandle(wintypes.HANDLE(mutex)))
    set_app_id("Tapik.VPN.Client")
    try:
        app = VPNClientApp()
        app.mainloop()
    except Exception:
        import traceback
        error_text = traceback.format_exc()
        try:
            with open(os.path.join(APP_DIR, ERROR_LOG), "a", encoding="utf-8") as f:
                f.write(error_text)
            messagebox.showerror("TapikVPN", error_text[-1500:])
        except Exception:
            pass
        raise
