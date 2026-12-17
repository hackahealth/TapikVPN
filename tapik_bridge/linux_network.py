"""Linux client: sing-box TUN configuration, nftables kill switch and DNS guard.

Pure builders (config / ruleset) plus small helpers that change the system. Nothing here runs at
import time. The builders are covered by tests/test_linux_client.py; root-only effects
(nft, resolvectl, /etc/resolv.conf) are kept in a few clearly separated functions.
"""

import ipaddress
import json
import os
import re
import shutil
import subprocess

from .routing import DEFAULT_SERVICES, SERVICE_GROUPS, services_match

TUN_NAME = "tapik0"
TUN_ADDRESSES = ["172.19.0.1/30", "fdfe:dcba:9876::1/126"]
TUN_DNS = "172.19.0.2"          # any address inside the TUN subnet: sing-box answers DNS sent to it
FAKEIP_V4 = "198.18.0.0/15"
FAKEIP_V6 = "fc00::/18"
DIRECT_MARK = 0x2025            # sing-box's own direct sockets (services mode); the kill switch lets them out
NFT_TABLE = "tapik_ks"
IP_CHECK_DOMAINS = ["ipwho.is", "ip-api.com", "ipify.org", "ident.me"]
IP_CHECK_CIDRS = ["1.1.1.1/32"]
LAN_V4 = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4"]
LAN_V6 = ["fe80::/10", "fc00::/7", "ff00::/8"]
RESOLV_CONF = "/etc/resolv.conf"
MODES = ("services", "full")


class NetworkError(RuntimeError):
    pass


# --------------------------------------------------------------------------- helpers

def run(cmd, check=False, timeout=15, input_text=None):
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=input_text)
    except FileNotFoundError:
        raise NetworkError(f"{cmd[0]} is not installed")
    except subprocess.TimeoutExpired:
        raise NetworkError(f"{' '.join(cmd[:2])} timed out")
    if check and done.returncode != 0:
        raise NetworkError(f"{' '.join(cmd[:3])} failed: {(done.stderr or done.stdout).strip()}")
    return done


def split_ips(ips):
    v4 = sorted({i for i in ips if ipaddress.ip_address(i).version == 4})
    v6 = sorted({i for i in ips if ipaddress.ip_address(i).version == 6})
    return v4, v6


def parse_resolv_conf(text, ignore=()):
    """IPv4 nameservers that are real upstream resolvers (not loopback, not the TUN's own)."""
    found = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            try:
                ip = ipaddress.ip_address(parts[1].split("%")[0])
            except ValueError:
                continue
            if ip.version == 4 and not ip.is_loopback and not ip.is_unspecified and str(ip) not in ignore \
                    and str(ip) not in found:
                found.append(str(ip))
    return found


def physical_dns_servers():
    """Upstream DNS servers of the normal connection, read before the tunnel changes anything."""
    servers = []
    if shutil.which("resolvectl"):
        try:
            out = run(["resolvectl", "dns"]).stdout
            servers += parse_resolv_conf("\n".join("nameserver " + w for w in out.replace(":", " ").split()
                                                   if re.match(r"^\d+\.\d+\.\d+\.\d+$", w)), (TUN_DNS,))
        except NetworkError:
            pass
    for path in ("/run/systemd/resolve/resolv.conf", RESOLV_CONF):
        try:
            with open(path, "r", encoding="utf-8") as f:
                servers += [s for s in parse_resolv_conf(f.read(), (TUN_DNS,)) if s not in servers]
        except OSError:
            pass
    return servers


def physical_has_ipv6():
    """True when the machine has a global IPv6 default route that is not the tunnel."""
    try:
        with open("/proc/net/ipv6_route", "r", encoding="ascii") as f:
            for line in f:
                p = line.split()
                if len(p) >= 10 and p[0] == "0" * 32 and p[1] == "00" and p[9] != TUN_NAME and p[8] != "00200200":
                    return True
    except OSError:
        pass
    return False


def selected_match(services, custom=()):
    """sing-box match fields for the chosen service groups (+ custom entries) and the IP-check hosts."""
    return services_match(list(services), list(custom) + IP_CHECK_DOMAINS + IP_CHECK_CIDRS)


# --------------------------------------------------------------------------- sing-box

def build_singbox_config(socks_port, bypass_ips, mode="services", services=None, custom=(),
                         ipv6_ok=False, direct_dns=None, block_quic=True, tun_name=TUN_NAME,
                         log_level="warn", direct_doh=None, domestic=None):
    """sing-box config: TUN -> local Tapik SOCKS5 (the bridge client), fail-closed.

    full:     every name is resolved by the bridge (FakeIP), everything goes to the bridge.
    services: only the chosen groups (AI by default) go to the bridge; the rest is direct, but the
              chosen names are never resolved locally and never leave outside the tunnel.
    There is no direct fallback for anything that is routed to the bridge.
    domestic: full mode only, the user's opt-in "Iran direct" list {"domains": [...], "cidrs": [...]}: those
              names are resolved by the ISP's DNS (or direct_doh) and, with those ranges, go direct; every
              other name is still answered by FakeIP and never asked outside the tunnel.
    direct_doh: in services mode, resolve the direct names through DoH to this bare IP (e.g. "1.1.1.1")
              instead of the ISP's plain DNS (which may be poisoned).
    """
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    services = list(DEFAULT_SERVICES if services is None else services)
    bypass = [ip + ("/128" if ":" in ip else "/32") for ip in bypass_ips if ip]
    tun = {
        "type": "tun", "tag": "tun-in", "interface_name": tun_name, "address": list(TUN_ADDRESSES),
        "auto_route": True, "strict_route": True, "stack": "mixed",
    }
    if bypass:
        tun["route_exclude_address"] = bypass
    servers = [{"type": "fakeip", "tag": "fakeip", "inet4_range": FAKEIP_V4, "inet6_range": FAKEIP_V6}]
    dns_rules = []
    head = [{"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"},
            {"port": 53, "action": "hijack-dns"}, {"port": 853, "action": "reject"}]
    rules = head
    config = {
        "log": {"level": log_level, "timestamp": True},
        "inbounds": [tun],
        "outbounds": [
            {"type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": int(socks_port)},
            {"type": "direct", "tag": "direct", "routing_mark": DIRECT_MARK},
            {"type": "block", "tag": "block"},
        ],
        "route": {"auto_detect_interface": True, "rules": rules, "final": "proxy" if mode == "full" else "direct"},
        "dns": {"servers": servers, "rules": dns_rules},
    }
    if mode == "full":
        queries = ["A", "AAAA"] if ipv6_ok else ["A"]
        if domestic and (domestic.get("domains") or domestic.get("cidrs")):
            servers.append(_direct_dns_server(direct_dns, direct_doh))
            if domestic.get("domains"):
                dns_rules.append({"domain_suffix": list(domestic["domains"]), "server": "direct-dns"})
            direct = {}
            if domestic.get("domains"):
                direct["domain_suffix"] = list(domestic["domains"])
            if domestic.get("cidrs"):
                direct["ip_cidr"] = list(domestic["cidrs"])
            rules.append(dict(direct, outbound="direct"))
        # Every name is answered by FakeIP at once; the bridge resolves the real address itself.
        dns_rules.append({"query_type": queries, "server": "fakeip", "rewrite_ttl": 1})
        # No AAAA answer without IPv6 at the bridge, and no HTTPS/SVCB records (they carry address hints/ECH).
        dns_rules.append({"query_type": ["AAAA", "HTTPS", "SVCB"], "action": "predefined", "rcode": "NOERROR"})
        # Record types other than A/AAAA go to a black hole on loopback: they time out, they never leave.
        servers.insert(0, {"type": "udp", "tag": "blackhole", "server": "127.0.0.1", "server_port": 9})
        config["dns"]["final"] = "blackhole"
        config["route"]["default_domain_resolver"] = "blackhole"
        if block_quic:
            rules.append({"network": "udp", "port": 443, "action": "reject"})
        if not ipv6_ok:
            rules.append({"ip_version": 6, "action": "reject"})
        return config

    match = selected_match(services, custom)
    servers.append(_direct_dns_server(direct_dns, direct_doh))
    config["dns"]["final"] = "direct-dns"
    config["route"]["default_domain_resolver"] = "direct-dns"
    if "domain_suffix" in match:
        queries = ["A", "AAAA"] if ipv6_ok else ["A"]
        dns_rules.append({"domain_suffix": match["domain_suffix"], "query_type": queries,
                          "server": "fakeip", "rewrite_ttl": 1})
        dns_rules.append({"domain_suffix": match["domain_suffix"], "action": "predefined", "rcode": "NOERROR"})
    protected = dict(match)
    protected["ip_cidr"] = list(match.get("ip_cidr", [])) + [FAKEIP_V4, FAKEIP_V6]
    if block_quic:
        rules.append(dict(protected, network="udp", port=443, action="reject"))
    if not ipv6_ok:
        rules.append(dict(protected, ip_version=6, action="reject"))
    rules.append(dict(protected, outbound="proxy"))
    if not physical_has_ipv6():
        config["dns"]["strategy"] = "ipv4_only"
        rules.append({"ip_version": 6, "action": "reject"})
    return config


def _direct_dns_server(direct_dns=None, direct_doh=None):
    if direct_doh:
        return {"type": "https", "tag": "direct-dns", "server": direct_doh, "server_port": 443,
                "path": "/dns-query", "routing_mark": DIRECT_MARK}
    isp_dns = direct_dns or physical_dns_servers() or ["9.9.9.9"]
    return {"type": "udp", "tag": "direct-dns", "server": isp_dns[0], "server_port": 53,
            "routing_mark": DIRECT_MARK}


# --------------------------------------------------------------------------- nftables kill switch

def _set(items):
    return "{ " + ", ".join(items) + " }"


def build_nft_ruleset(bridge_ips, bridge_port, mode="services", allow_lan=False, tun_name=TUN_NAME,
                      lock=False, services=None, custom=(), domestic=False):
    """nftables ruleset text for table inet tapik_ks (output hook only).

    full (or lock=True): default drop. Only loopback, the tunnel, the bridge itself, DHCP/ND and
        (optionally) the LAN may leave; plain DNS (53/853) never leaves the tunnel, IPv6 is dropped
        unless it is the tunnel or the bridge.
    services: nothing global is blocked (non-selected traffic is direct on purpose), but plain DNS
        outside the tunnel is dropped (except sing-box's own marked queries), selected IP ranges
        cannot leave outside the tunnel, and the whole selected set stays fail-closed through `lock`.
    domestic: full mode with the user's "Iran direct" list: sing-box's own marked sockets (only the listed
        destinations and their DNS) may leave; the lock ruleset never has this exception.
    """
    v4, v6 = split_ips(bridge_ips)
    port = int(bridge_port)
    full = lock or mode == "full"
    lines = [f"table inet {NFT_TABLE} {{", "  chain output {",
             "    type filter hook output priority -10; policy accept;",
             '    oifname "lo" accept',
             f'    oifname "{tun_name}" accept']
    if v4:
        lines.append(f"    ip daddr {_set(v4)} tcp dport {port} accept")
    if v6:
        lines.append(f"    ip6 daddr {_set(v6)} tcp dport {port} accept")
    marked = not lock and (mode == "services" or bool(domestic))
    lines += [f"    meta mark {DIRECT_MARK:#x} accept" if marked else "    # (no marked direct traffic)",
              "    udp sport 68 udp dport 67 accept",
              "    udp sport 546 udp dport 547 accept",
              "    icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept",
              "    meta l4proto { tcp, udp } th dport { 53, 853 } drop"]
    if full:
        if allow_lan:
            lines.append(f"    ip daddr {_set(LAN_V4)} accept")
            lines.append(f"    ip6 daddr {_set(LAN_V6)} accept")
        lines.append("    drop")
    else:
        match = selected_match(DEFAULT_SERVICES if services is None else services, custom)
        v4c = [c for c in match.get("ip_cidr", []) if ":" not in c]
        v6c = [c for c in match.get("ip_cidr", []) if ":" in c]
        if v4c:
            lines.append(f"    ip daddr {_set(v4c)} drop")
        if v6c:
            lines.append(f"    ip6 daddr {_set(v6c)} drop")
    lines += ["  }", "}", ""]
    return "\n".join(lines)


def nft_apply(ruleset):
    """Replace the kill-switch table atomically (a missing table is created)."""
    text = f"table inet {NFT_TABLE}\ndelete table inet {NFT_TABLE}\n{ruleset}"
    run(["nft", "-f", "-"], check=True, input_text=text)


def nft_check(ruleset):
    run(["nft", "-c", "-f", "-"], check=True, input_text=ruleset)


def nft_remove():
    run(["nft", "delete", "table", "inet", NFT_TABLE])


def nft_present():
    try:
        return run(["nft", "list", "table", "inet", NFT_TABLE]).returncode == 0
    except NetworkError:
        return False


# --------------------------------------------------------------------------- DNS guard

class DnsGuard:
    """Point the system resolver at the tunnel so no name is ever asked outside it.

    systemd-resolved: DNS server and "~." routing domain on the TUN link (resolved then uses only that
    link for every name). Otherwise /etc/resolv.conf is replaced (and restored on disconnect).
    """

    def __init__(self, state_dir, tun_name=TUN_NAME, resolv_path=RESOLV_CONF):
        self.state_dir = state_dir
        self.tun = tun_name
        self.resolv_path = resolv_path
        self.backup = os.path.join(state_dir, "resolv.conf.backup")
        self.method = None

    def apply(self):
        if shutil.which("resolvectl") and run(["resolvectl", "status"]).returncode == 0:
            run(["resolvectl", "dns", self.tun, TUN_DNS], check=True)
            run(["resolvectl", "domain", self.tun, "~."], check=True)
            run(["resolvectl", "default-route", self.tun, "yes"])
            run(["resolvectl", "flush-caches"])
            self.method = "resolved"
            return self.method
        os.makedirs(self.state_dir, exist_ok=True)
        if not os.path.exists(self.backup):
            if os.path.islink(self.resolv_path):
                with open(self.backup + ".link", "w", encoding="utf-8") as f:
                    f.write(os.readlink(self.resolv_path))
                open(self.backup, "w", encoding="utf-8").close()
            else:
                shutil.copy2(self.resolv_path, self.backup)
        tmp = self.resolv_path + ".tapik"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(f"# written by tapik-linux; restored on disconnect\nnameserver {TUN_DNS}\noptions timeout:3 attempts:2\n")
        os.replace(tmp, self.resolv_path)
        self.method = "resolv.conf"
        return self.method

    def restore(self):
        if shutil.which("resolvectl"):
            run(["resolvectl", "revert", self.tun])
        if os.path.exists(self.backup):
            link = self.backup + ".link"
            try:
                if os.path.exists(link):
                    with open(link, encoding="utf-8") as f:
                        target = f.read()
                    os.unlink(self.resolv_path)
                    os.symlink(target, self.resolv_path)
                else:
                    shutil.copy2(self.backup, self.resolv_path)
            finally:
                for p in (self.backup, link):
                    if os.path.exists(p):
                        os.unlink(p)

    @staticmethod
    def points_to_tunnel(resolv_path=RESOLV_CONF, tun_name=TUN_NAME):
        """True when queries from this machine end up in the tunnel's resolver."""
        try:
            if shutil.which("resolvectl"):
                out = run(["resolvectl", "dns", tun_name]).stdout
                dom = run(["resolvectl", "domain", tun_name]).stdout
                if TUN_DNS in out and "~." in dom:
                    return True
            with open(resolv_path, "r", encoding="utf-8") as f:
                names = [p[1] for p in (l.split() for l in f.read().splitlines()) if len(p) >= 2 and p[0] == "nameserver"]
            return names == [TUN_DNS]
        except (OSError, NetworkError):
            return False


# --------------------------------------------------------------------------- recovery state

def save_state(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.replace(tmp, path)


def load_state(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def group_titles(services):
    return ", ".join(SERVICE_GROUPS[g]["title"].split(":")[0] for g in services if g in SERVICE_GROUPS)
