"""Find and clean leftovers of earlier VPN sessions before connecting (Linux and Windows).

A finding is a dict:
    id      short stable name, e.g. "tapik_link"
    ours    True when Tapik itself made it: cleaned automatically before connecting.
            False when another program (wg-quick, Docker, an old VPN) made it: only reported, and cleaned only
            with an explicit "--all" / button press.
    detail  one line for the log
    fix     list of commands (argv lists) that remove it
    undo    list of commands that put it back (saved to a backup file before anything changes)

Parsers and scanners are pure (tested with sample `ip -j` / `route print` / `ipconfig /displaydns` output).
`collect_*` read the system, `apply` changes it. Nothing runs at import time.
"""

import ipaddress
import json
import os
import re
import time

from .dohresolve import SINKHOLE_PREFIXES

# Same values as linux_network (kept here so the scanner stays importable on Windows).
TUN_NAME = "tapik0"
TUN_NET = "172.19.0.0/30"
FAKEIP_V4 = "198.18.0.0/15"
NFT_TABLE = "tapik_ks"
SINGBOX_TABLE = 2022          # sing-box auto_route default iproute2 table
WG_QUICK_TABLE = 51820        # wg-quick default table / fwmark
NM_CONF_DIR = "/etc/NetworkManager/conf.d"
NM_UNMANAGED_FILE = "tapik-unmanaged.conf"
NM_UNMANAGED_TEXT = f"[keyfile]\nunmanaged-devices=interface-name:{TUN_NAME}\n"
WIN_RULE_PREFIXES = ("MyVPN_KS_", "MyVPN_AL_")


def _finding(fid, ours, detail, fix=(), undo=()):
    return {"id": fid, "ours": bool(ours), "detail": detail, "fix": [list(c) for c in fix],
            "undo": [list(c) for c in undo]}


def _net(text):
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def _route_dst(route):
    dst = route.get("dst", "")
    if dst == "default":
        return "0.0.0.0/0" if route.get("family", 4) != 6 else "::/0"
    if dst and "/" not in dst:
        return dst + ("/128" if ":" in dst else "/32")
    return dst


# --------------------------------------------------------------------------- Linux

def linux_scan(rules, routes, addrs, nft_tables=(), connected=False, singbox_ours=False,
               nm_present=False, nm_unmanaged=False, tun_name=TUN_NAME):
    """Findings from `ip -j rule`, `ip -j route show table all`, `ip -j addr`.

    connected: a Tapik session is running now (then nothing of ours is touched).
    singbox_ours: the last Tapik session left state with a sing-box that is no longer running, so the
                  sing-box rules/table 2022 are Tapik's.
    """
    out = []
    links = {a.get("ifname"): a for a in addrs}
    if not connected and tun_name in links:
        out.append(_finding("tapik_link", True, f"interface {tun_name} left by an earlier session",
                            fix=[["ip", "link", "delete", tun_name]]))
    if not connected and NFT_TABLE in nft_tables:
        out.append(_finding("tapik_nft", True, f"kill switch table inet {NFT_TABLE} still blocks traffic",
                            fix=[["nft", "delete", "table", "inet", NFT_TABLE]]))

    has_wg_link = any(str(name).startswith("wg") or a.get("linkinfo", {}).get("info_kind") == "wireguard"
                      for name, a in links.items())
    wg_left = not has_wg_link and any(str(r.get("table", "")) == str(WG_QUICK_TABLE) for r in rules)
    for rule in rules:
        table = str(rule.get("table", ""))
        prio = rule.get("priority")
        spec = _rule_spec(rule)
        if not connected and table == str(SINGBOX_TABLE):
            out.append(_finding("singbox_rule", singbox_ours,
                                f"policy rule {prio}: {' '.join(spec)} (sing-box table {SINGBOX_TABLE})",
                                fix=[["ip", "-" + _fam(rule), "rule", "del", "priority", str(prio)] + spec],
                                undo=[["ip", "-" + _fam(rule), "rule", "add", "priority", str(prio)] + spec]))
        elif wg_left and (table == str(WG_QUICK_TABLE) or (
                table == "main" and rule.get("suppress_prefixlen") == 0)):
            out.append(_finding("wg_quick_rule", False,
                                f"wg-quick rule {prio}: {' '.join(spec)} but no WireGuard interface is up",
                                fix=[["ip", "-" + _fam(rule), "rule", "del", "priority", str(prio)] + spec],
                                undo=[["ip", "-" + _fam(rule), "rule", "add", "priority", str(prio)] + spec]))

    for route in routes:
        table = str(route.get("table", "main"))
        rtype = route.get("type", "unicast")
        dst = _route_dst(route)
        fam = "6" if ":" in dst else "4"
        if not connected and table == str(SINGBOX_TABLE):
            spec = _route_spec(route, dst)
            out.append(_finding("singbox_route", singbox_ours, f"route {' '.join(spec)} in sing-box table",
                                fix=[["ip", "-" + fam, "route", "del"] + spec],
                                undo=[["ip", "-" + fam, "route", "add"] + spec]))
            continue
        if table not in ("main", "254"):
            continue
        if rtype in ("blackhole", "unreachable", "prohibit") and dst in ("0.0.0.0/0", "::/0", "0.0.0.0/1",
                                                                        "128.0.0.0/1"):
            spec = _route_spec(route, dst)
            out.append(_finding("blackhole_default", False, f"{rtype} route for {dst} drops internet traffic",
                                fix=[["ip", "-" + fam, "route", "del"] + spec],
                                undo=[["ip", "-" + fam, "route", "add"] + spec]))
        dev = route.get("dev")
        if dst in ("0.0.0.0/0", "::/0") and dev and dev not in links:
            spec = _route_spec(route, dst)
            out.append(_finding("dead_default", False, f"default route via missing interface {dev}",
                                fix=[["ip", "-" + fam, "route", "del"] + spec],
                                undo=[]))

    ours_nets = [ipaddress.ip_network(TUN_NET), ipaddress.ip_network(FAKEIP_V4)]
    for name, link in links.items():
        if name in (tun_name, "lo"):
            continue
        for info in link.get("addr_info", []):
            if info.get("family") != "inet":
                continue
            net = _net(f"{info.get('local')}/{info.get('prefixlen', 32)}")
            if net and any(net.overlaps(o) for o in ours_nets):
                out.append(_finding("subnet_overlap", False,
                                    f"{name} has {net}, which overlaps Tapik's tunnel/FakeIP range; "
                                    f"traffic for it may go to {name}"))
    if nm_present and not nm_unmanaged:
        path = os.path.join(NM_CONF_DIR, NM_UNMANAGED_FILE)
        out.append(_finding("nm_unmanaged", True,
                            f"NetworkManager may take over {tun_name}; mark it unmanaged ({path})",
                            fix=[["tapik-write", path, NM_UNMANAGED_TEXT], ["nmcli", "general", "reload"]],
                            undo=[["rm", "-f", path]]))
    return out


def _fam(rule):
    return "6" if ":" in str(rule.get("src", "")) + str(rule.get("dst", "")) or rule.get("family") == 6 else "4"


def _rule_spec(rule):
    spec = []
    if "not" in rule:              # `ip -j` prints flags as "not": null
        spec.append("not")
    for key, word in (("src", "from"), ("dst", "to")):
        val = rule.get(key)
        if val and val != "all":
            plen = rule.get(key + "len")
            spec += [word, f"{val}/{plen}" if plen is not None else val]
        elif key == "src":
            spec += ["from", "all"]
    if rule.get("fwmark"):
        spec += ["fwmark", str(rule["fwmark"])]
    if rule.get("iif"):
        spec += ["iif", rule["iif"]]
    if rule.get("oif"):
        spec += ["oif", rule["oif"]]
    if rule.get("table"):
        spec += ["table", str(rule["table"])]
    if rule.get("suppress_prefixlen") is not None:
        spec += ["suppress_prefixlength", str(rule["suppress_prefixlen"])]
    elif rule.get("action") and rule["action"] != "to_tbl":
        spec.append(rule["action"])
    return spec


def _route_spec(route, dst):
    rtype = route.get("type", "unicast")
    spec = ([rtype] if rtype != "unicast" else []) + [dst]
    if route.get("gateway"):
        spec += ["via", route["gateway"]]
    if route.get("dev"):
        spec += ["dev", route["dev"]]
    table = str(route.get("table", "main"))
    if table not in ("main", "254"):
        spec += ["table", table]
    if route.get("metric") is not None:
        spec += ["metric", str(route["metric"])]
    return spec


def collect_linux(run, state=None, pid_alive=lambda pid: False):
    """Read the system and return linux_scan() findings. run(argv) -> CompletedProcess."""
    def js(cmd):
        res = run(cmd)
        try:
            return json.loads(res.stdout or "[]") if res.returncode == 0 else []
        except ValueError:
            return []
    rules = js(["ip", "-j", "-4", "rule"]) + [dict(r, family=6) for r in js(["ip", "-j", "-6", "rule"])]
    routes = js(["ip", "-j", "-4", "route", "show", "table", "all"])
    routes += [dict(r, family=6) for r in js(["ip", "-j", "-6", "route", "show", "table", "all"])]
    addrs = js(["ip", "-j", "addr"])
    tables = []
    res = run(["nft", "list", "tables"])
    if res.returncode == 0:
        tables = [line.split()[-1] for line in (res.stdout or "").splitlines() if line.startswith("table ")]
    state = state or {}
    connected = bool(state) and pid_alive(state.get("pid"))
    singbox_ours = bool(state) and not pid_alive(state.get("singbox_pid"))
    nm_present = os.path.isdir(NM_CONF_DIR)
    nm_unmanaged = nm_present and _nm_unmanaged(NM_CONF_DIR)
    return linux_scan(rules, routes, addrs, tables, connected, singbox_ours, nm_present, nm_unmanaged)


def _nm_unmanaged(conf_dir, tun_name=TUN_NAME):
    try:
        for name in os.listdir(conf_dir):
            if name.endswith(".conf"):
                with open(os.path.join(conf_dir, name), encoding="utf-8", errors="replace") as f:
                    if f"interface-name:{tun_name}" in f.read():
                        return True
    except OSError:
        pass
    return False


# --------------------------------------------------------------------------- Windows

_ROUTE_LINE = re.compile(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\S+)?\s*(\d+)?\s*$")


def parse_route_print(text):
    """IPv4 routes from `route print -4`: [{dest, mask, gateway, iface, metric, persistent}]."""
    routes, section = [], None
    for line in text.splitlines():
        low = line.strip().lower()
        if low.startswith("active routes"):
            section = "active"
            continue
        if low.startswith("persistent routes"):
            section = "persistent"
            continue
        if low.startswith("ipv6 route table"):
            section = None
            continue
        if section is None:
            continue
        m = _ROUTE_LINE.match(line)
        if not m:
            continue
        dest, mask, gw, iface, metric = m.groups()
        if section == "persistent":
            # Network Address  Netmask  Gateway Address  Metric
            routes.append({"dest": dest, "mask": mask, "gateway": gw, "iface": None,
                           "metric": int(iface) if iface and iface.isdigit() else None,
                           "persistent": True})
        else:
            routes.append({"dest": dest, "mask": mask, "gateway": gw, "iface": iface,
                           "metric": int(metric) if metric else None, "persistent": False})
    return routes


def _prefix(mask):
    try:
        return ipaddress.ip_network(f"0.0.0.0/{mask}").prefixlen
    except ValueError:
        return None


def windows_scan(routes, adapter_addrs, fw_rules=(), connected=False, ks_recovery=False,
                 antileak_recovery=False):
    """routes: parse_route_print(); adapter_addrs: ["192.168.1.5/24", ...] of adapters that are up;
    fw_rules: display names of firewall rules that start with MyVPN_."""
    out = []
    nets = [n for n in (_net(a) for a in adapter_addrs) if n]
    ips = {str(ipaddress.ip_interface(a).ip) for a in adapter_addrs if _net(a)}
    split = {("0.0.0.0", "128.0.0.0"), ("128.0.0.0", "128.0.0.0"), ("0.0.0.0", "0.0.0.0")}

    def gateway_reachable(gw):
        if gw.lower() in ("on-link", "0.0.0.0"):
            return True
        try:
            addr = ipaddress.ip_address(gw)
        except ValueError:
            return True
        return any(addr in n for n in nets)

    def route_cmd(verb, r):
        cmd = ["route", verb, r["dest"], "mask", r["mask"], r["gateway"]]
        if verb == "add" and r.get("metric"):
            cmd += ["metric", str(r["metric"])]
        if verb == "add" and r.get("persistent"):
            cmd.insert(1, "-p")
        return cmd

    seen = set()
    for r in routes:
        key = (r["dest"], r["mask"], r["gateway"])
        if key in seen or (connected and (r["dest"], r["mask"]) in split):
            continue
        iface_gone = (not r["persistent"] and r.get("iface") not in (None, "127.0.0.1", "On-link")
                      and r["iface"] not in ips)
        gw_gone = r["gateway"] != "On-link" and not gateway_reachable(r["gateway"])
        if (r["dest"], r["mask"]) in split and not connected and (iface_gone or gw_gone):
            seen.add(key)
            what = "persistent " if r["persistent"] else ""
            out.append(_finding("stale_default_route", False,
                                f"{what}route {r['dest']}/{_prefix(r['mask'])} via {r['gateway']} "
                                "points to an interface that no longer exists (left by a VPN)",
                                fix=[route_cmd("delete", r)], undo=[route_cmd("add", r)]))
        elif r["persistent"] and gw_gone:
            seen.add(key)
            out.append(_finding("stale_persistent_route", False,
                                f"persistent route {r['dest']}/{_prefix(r['mask'])} via {r['gateway']} has no "
                                "reachable gateway", fix=[route_cmd("delete", r)], undo=[route_cmd("add", r)]))
    if not connected and not ks_recovery:
        ks = sorted(n for n in fw_rules if n.startswith("MyVPN_KS_"))
        if ks:
            out.append(_finding("tapik_fw_rules", True,
                                f"{len(ks)} Kill Switch firewall rules left without an active Kill Switch",
                                fix=[["powershell", "-NoProfile", "-Command",
                                      "Get-NetFirewallRule -DisplayName 'MyVPN_KS_*' -ErrorAction "
                                      "SilentlyContinue | Remove-NetFirewallRule"]]))
    if not connected and not antileak_recovery:
        al = sorted(n for n in fw_rules if n.startswith("MyVPN_AL_"))
        if al:
            out.append(_finding("tapik_antileak_rules", True,
                                f"{len(al)} anti-leak firewall rules left without an active session",
                                fix=[["powershell", "-NoProfile", "-Command",
                                      "Get-NetFirewallRule -DisplayName 'MyVPN_AL_*' -ErrorAction "
                                      "SilentlyContinue | Remove-NetFirewallRule"]]))
    return out


def collect_windows(run, connected=False, ks_recovery=False, antileak_recovery=False):
    res = run(["route", "print", "-4"])
    routes = parse_route_print(res.stdout or "")
    script = ("$a=@(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
              "Where-Object { $_.AddressState -eq 'Preferred' } | ForEach-Object { \"$($_.IPAddress)/$($_.PrefixLength)\" });"
              "$r=@(Get-NetFirewallRule -DisplayName 'MyVPN_*' -ErrorAction SilentlyContinue | "
              "Select-Object -ExpandProperty DisplayName);"
              "@{Addrs=$a; Rules=$r} | ConvertTo-Json -Compress")
    res = run(["powershell", "-NoProfile", "-Command", script])
    try:
        data = json.loads(res.stdout or "{}") or {}
    except ValueError:
        data = {}
    addrs = _as_list(data.get("Addrs"))
    rules = _as_list(data.get("Rules"))
    return windows_scan(routes, addrs, rules, connected, ks_recovery, antileak_recovery)


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


# --------------------------------------------------------------------------- DNS cache

def parse_displaydns(text):
    """[(name, ip)] A/AAAA records from `ipconfig /displaydns` (English output; other languages give fewer rows)."""
    out, name = [], None
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, val = line.partition(":")
        key, val = key.strip(" .").lower(), val.strip()
        if key == "record name":
            name = val.rstrip(".").lower()
        elif name and ("(host) record" in key or key in ("a (host) record", "aaaa record")):
            out.append((name, val))
    return out


def sinkhole_records(entries, sinkholes=SINKHOLE_PREFIXES):
    """Names whose cached answer is a filtering sinkhole (e.g. 10.10.34.x)."""
    return sorted({name for name, ip in entries if ip.startswith(tuple(sinkholes))})


def dns_cache_finding(names, platform="windows"):
    if not names:
        return []
    fix = [["ipconfig", "/flushdns"]] if platform == "windows" else [["resolvectl", "flush-caches"]]
    shown = ", ".join(names[:5]) + (f" +{len(names) - 5}" if len(names) > 5 else "")
    return [_finding("dns_sinkhole_cache", True,
                     f"DNS cache holds filtered answers for {shown}; flushing the cache so they are asked again",
                     fix=fix)]


# --------------------------------------------------------------------------- apply

def apply(findings, run, include_foreign=False, dry_run=False, backup_path=None, log=print):
    """Run the fix commands of our findings (and of foreign ones with include_foreign).

    The undo commands are written to backup_path first. Returns (done, skipped) lists of findings.
    """
    done, skipped = [], []
    for f in findings:
        (done if (f["ours"] or include_foreign) and f["fix"] else skipped).append(f)
    if dry_run or not done:
        return done, skipped
    if backup_path:
        try:
            old = []
            if os.path.exists(backup_path):
                with open(backup_path, encoding="utf-8") as fh:
                    old = json.load(fh)
            old.append({"time": int(time.time()), "undo": [c for f in done for c in f["undo"]],
                        "removed": [f["detail"] for f in done]})
            os.makedirs(os.path.dirname(backup_path) or ".", exist_ok=True)
            with open(backup_path + ".tmp", "w", encoding="utf-8") as fh:
                json.dump(old[-20:], fh, indent=1)
            os.replace(backup_path + ".tmp", backup_path)
        except (OSError, ValueError) as error:
            log(f"[Clean] backup not written ({error}); nothing changed")
            return [], findings
    for f in done:
        for cmd in f["fix"]:
            if cmd[0] == "tapik-write":
                try:
                    os.makedirs(os.path.dirname(cmd[1]), exist_ok=True)
                    with open(cmd[1], "w", encoding="utf-8") as fh:
                        fh.write(cmd[2])
                except OSError as error:
                    log(f"[Clean] {cmd[1]}: {error}")
                continue
            res = run(cmd)
            if getattr(res, "returncode", 0):
                log(f"[Clean] '{' '.join(cmd)}' failed: {(res.stderr or res.stdout or '').strip()[:200]}")
    return done, skipped


def undo_last(run, backup_path, log=print):
    """Put back what the last apply() removed."""
    try:
        with open(backup_path, encoding="utf-8") as fh:
            history = json.load(fh)
    except (OSError, ValueError):
        return 0
    if not history:
        return 0
    last = history.pop()
    for cmd in last.get("undo", []):
        if cmd[:2] == ["rm", "-f"]:
            try:
                os.unlink(cmd[2])
            except OSError:
                pass
            continue
        res = run(cmd)
        if getattr(res, "returncode", 0):
            log(f"[Clean] '{' '.join(cmd)}' failed: {(res.stderr or res.stdout or '').strip()[:200]}")
    with open(backup_path, "w", encoding="utf-8") as fh:
        json.dump(history, fh, indent=1)
    return len(last.get("undo", []))


def report(findings, done=(), skipped=(), dry_run=False):
    """Log lines for the user."""
    lines = []
    done_ids = {id(f) for f in done}
    for f in findings:
        if id(f) in done_ids:
            tag = "would clean" if dry_run else "cleaned"
        else:
            tag = "found (not changed)" if not f["ours"] else "found"
        lines.append(f"[Clean] {tag}: {f['detail']}")
    if any(not f["ours"] and id(f) not in done_ids for f in findings):
        lines.append("[Clean] Items made by other programs were left alone; clean them with --all "
                     "(Windows: Settings > Clean network leftovers). Undo restores them.")
    return lines
