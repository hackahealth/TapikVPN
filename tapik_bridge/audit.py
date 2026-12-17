"""Bridge server audit (roadmap phase 11): hosting risk, TCP congestion control, open ports, clean SNI names.

Nothing here changes the system except enable_bbr()/disable_bbr(), which run only on an explicit command
(`admin bbr on --yes` / `admin bbr off`) and keep what they changed so it can be put back.
"""

import ipaddress
import json
import os
import socket
import ssl
import time

RISK_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hosting_risk.json")
SYSCTL_FILE = "/etc/sysctl.d/90-tapik-bbr.conf"
SYSCTL_KEYS = ("net.core.default_qdisc", "net.ipv4.tcp_congestion_control")
# Large sites that serve TLS 1.3 with h2 from many addresses; candidates for the Bridge's SNI field.
SNI_CANDIDATES = (
    "www.microsoft.com", "www.apple.com", "dl.google.com", "www.cloudflare.com", "www.mozilla.org",
    "www.amazon.com", "aws.amazon.com", "www.speedtest.net", "www.samsung.com", "www.nvidia.com",
    "www.intel.com", "www.oracle.com", "www.icloud.com", "addons.mozilla.org", "www.yahoo.com",
)


# --------------------------------------------------------------------------- hosting risk

def load_risk(path=RISK_FILE):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return {str(k): v for k, v in data.get("asn", {}).items()}


def hosting_risk(asn, org="", table=None):
    """{"level": low|medium|high|unknown, "name", "why"} for an AS number (int/str, 'AS123' accepted)."""
    table = load_risk() if table is None else table
    key = str(asn or "").upper().strip()
    key = key[2:] if key.startswith("AS") else key
    entry = table.get(key)
    if entry:
        return {"asn": key, "level": entry.get("risk", "unknown"), "name": entry.get("name", org or ""),
                "why": entry.get("why", "")}
    return {"asn": key, "level": "unknown", "name": org or "",
            "why": "This provider is not in the list; test the Bridge from Iran (doctor on a phone or PC) "
                   "before relying on it."}


def public_identity(timeout=6):
    """(ip, asn, org) of this server as seen from the internet, or (None, None, None)."""
    import urllib.request
    try:
        req = urllib.request.Request("https://ipwho.is/?fields=ip,connection", headers={"User-Agent": "TapikVPN"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read(64 * 1024).decode())
        conn = data.get("connection") or {}
        return data.get("ip"), conn.get("asn"), conn.get("org") or conn.get("isp")
    except Exception:
        return None, None, None


# --------------------------------------------------------------------------- BBR

def _read(path):
    try:
        with open(path, encoding="ascii") as f:
            return f.read().strip()
    except OSError:
        return None


def bbr_status(proc="/proc/sys"):
    """{"congestion": "cubic", "available": [...], "qdisc": "fq_codel", "bbr": bool, "possible": bool}."""
    cc = _read(os.path.join(proc, "net/ipv4/tcp_congestion_control"))
    avail = (_read(os.path.join(proc, "net/ipv4/tcp_available_congestion_control")) or "").split()
    qdisc = _read(os.path.join(proc, "net/core/default_qdisc"))
    return {"congestion": cc, "available": avail, "qdisc": qdisc, "bbr": cc == "bbr",
            "possible": cc is not None and ("bbr" in avail or os.path.exists("/lib/modules")),
            "supported": cc is not None}


def enable_bbr(run, state_path, sysctl_file=SYSCTL_FILE, proc="/proc/sys"):
    """Turn on BBR + fq (Linux, root). Saves the previous values to state_path for disable_bbr()."""
    status = bbr_status(proc)
    if not status["supported"]:
        raise RuntimeError("not a Linux system with /proc/sys (BBR is Linux only)")
    if status["bbr"] and os.path.exists(sysctl_file):
        return False
    if "bbr" not in status["available"]:
        run(["modprobe", "tcp_bbr"])
        status = bbr_status(proc)
        if "bbr" not in status["available"]:
            raise RuntimeError("the kernel has no BBR (tcp_bbr module missing)")
    os.makedirs(os.path.dirname(state_path) or ".", exist_ok=True)
    with open(state_path, "w", encoding="utf-8") as f:
        json.dump({"net.core.default_qdisc": status["qdisc"], "net.ipv4.tcp_congestion_control": status["congestion"],
                   "file_existed": os.path.exists(sysctl_file)}, f)
    with open(sysctl_file, "w", encoding="ascii") as f:
        f.write("# TapikVPN: BBR congestion control (undo: python -m tapik_bridge.admin bbr off)\n"
                "net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n")
    res = run(["sysctl", "-p", sysctl_file])
    if getattr(res, "returncode", 0):
        raise RuntimeError("sysctl failed: " + (res.stderr or res.stdout or "").strip())
    return True


def disable_bbr(run, state_path, sysctl_file=SYSCTL_FILE):
    """Put back the values enable_bbr() replaced and remove its sysctl file."""
    try:
        with open(state_path, encoding="utf-8") as f:
            saved = json.load(f)
    except (OSError, ValueError):
        saved = None
    if os.path.exists(sysctl_file):
        os.remove(sysctl_file)
    if not saved:
        return False
    for key in SYSCTL_KEYS:
        if saved.get(key):
            run(["sysctl", "-w", f"{key}={saved[key]}"])
    os.remove(state_path)
    return True


# --------------------------------------------------------------------------- listening ports

def parse_proc_net(text, v6=False):
    """Listening TCP sockets from /proc/net/tcp(6): [(address, port)]."""
    out = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4 or parts[3] != "0A":          # 0A = LISTEN
            continue
        hexaddr, hexport = parts[1].split(":")
        raw = bytes.fromhex(hexaddr)
        if v6:
            raw = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
            addr = str(ipaddress.IPv6Address(raw))
        else:
            addr = str(ipaddress.IPv4Address(raw[::-1]))
        out.append((addr, int(hexport, 16)))
    return sorted(set(out))


def listening_ports(proc="/proc/net"):
    out = []
    for name, v6 in (("tcp", False), ("tcp6", True)):
        text = _read(os.path.join(proc, name))
        if text:
            out += parse_proc_net(text, v6)
    return out


def exposed_ports(listening, expected=()):
    """Ports reachable from outside (not loopback) that the Bridge does not use."""
    expected = set(int(p) for p in expected if p)
    out = []
    for addr, port in listening:
        try:
            if ipaddress.ip_address(addr).is_loopback:
                continue
        except ValueError:
            continue
        if port not in expected and port not in (22,):
            out.append((addr, port))
    return sorted(set(out))


# --------------------------------------------------------------------------- clean SNI

def probe_sni(name, address=None, port=443, timeout=5.0, context=None):
    """TLS handshake to name (or to address with SNI name): {"name", "ok", "tls13", "h2", "ms", "error"}."""
    ctx = context or ssl.create_default_context()
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    started = time.monotonic()
    try:
        with socket.create_connection((address or name, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=name) as tls:
                version, alpn = tls.version(), tls.selected_alpn_protocol()
        ms = round((time.monotonic() - started) * 1000)
        return {"name": name, "ok": version == "TLSv1.3" and alpn == "h2", "tls13": version == "TLSv1.3",
                "h2": alpn == "h2", "ms": ms, "error": ""}
    except (OSError, ssl.SSLError) as error:
        return {"name": name, "ok": False, "tls13": False, "h2": False, "ms": None,
                "error": str(error)[:120] or type(error).__name__}


def sni_scan(names=SNI_CANDIDATES, probe=probe_sni, workers=8, **kw):
    """Probe names in parallel; the good ones (TLS 1.3 + h2) first, fastest first."""
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(names)))) as pool:
        results = list(pool.map(lambda n: probe(n, **kw), names))
    return sorted(results, key=lambda r: (not r["ok"], r["ms"] if r["ms"] is not None else 1e9, r["name"]))


# --------------------------------------------------------------------------- report

def audit(cfg=None, identity=None, bbr=None, listening=None, risk_table=None):
    """Findings for this server: [{"id", "level": ok|warn|info, "en", "fa"}]."""
    cfg = cfg or {}
    out = []
    ip, asn, org = identity if identity is not None else public_identity()
    if asn:
        risk = hosting_risk(asn, org, risk_table)
        level = {"high": "warn", "medium": "warn", "low": "ok"}.get(risk["level"], "info")
        out.append({"id": "hosting", "level": level,
                    "en": f"Hosting AS{risk['asn']} {risk['name']} ({ip}): risk {risk['level']}. {risk['why']}",
                    "fa": f"میزبان AS{risk['asn']} {risk['name']} ({ip}): ریسک {risk['level']}. {risk['why']}"})
    else:
        out.append({"id": "hosting", "level": "info", "en": "Public address/provider could not be looked up.",
                    "fa": "آدرس عمومی و ارائه‌دهنده پیدا نشد."})
    bbr = bbr if bbr is not None else bbr_status()
    if not bbr["supported"]:
        out.append({"id": "bbr", "level": "info", "en": "Congestion control: not a Linux server (BBR is Linux only).",
                    "fa": "کنترل ازدحام: سرور لینوکس نیست (BBR فقط لینوکس)."})
    elif bbr["bbr"]:
        out.append({"id": "bbr", "level": "ok", "en": f"BBR is on (qdisc {bbr['qdisc']}).",
                    "fa": f"BBR روشن است (qdisc {bbr['qdisc']})."})
    else:
        out.append({"id": "bbr", "level": "warn",
                    "en": f"Congestion control is {bbr['congestion']}; BBR is usually much faster on lossy "
                          "international links. Turn on: `admin bbr on --yes` (undo: `admin bbr off`).",
                    "fa": f"کنترل ازدحام {bbr['congestion']} است؛ BBR روی لینک‌های بین‌المللی پرافت معمولاً خیلی سریع‌تر است. "
                          "روشن کردن: `admin bbr on --yes` (برگشت: `admin bbr off`)."})
    expected = [cfg.get("port"), cfg.get("http_port"), cfg.get("chrome_port"), cfg.get("socks_port"),
                (cfg.get("wireguard") or {}).get("port")]
    expected += [v.get("port") for v in (cfg.get("vpn_servers") or {}).values() if isinstance(v, dict)]
    expected += [v.get("port") for v in (cfg.get("engine") or {}).values() if isinstance(v, dict)]
    exposed = exposed_ports(listening if listening is not None else listening_ports(), expected)
    if exposed:
        ports = ", ".join(f"{p}" for p in sorted({p for _, p in exposed}))
        out.append({"id": "ports", "level": "warn",
                    "en": f"Other services listen on public ports: {ports}. Close what you do not need "
                          "(each open service is more for scanners and the filter to find).",
                    "fa": f"سرویس‌های دیگری روی پورت‌های عمومی گوش می‌دهند: {ports}. هرچه لازم نیست ببندید."})
    else:
        out.append({"id": "ports", "level": "ok", "en": "No unexpected public ports.",
                    "fa": "پورت عمومی غیرمنتظره‌ای باز نیست."})
    vs = cfg.get("vpn_servers") or {}
    old = [n.upper() for n in ("pptp", "l2tp") if (vs.get(n) or {}).get("enabled")]
    if old:
        out.append({"id": "legacy", "level": "warn",
                    "en": f"{' and '.join(old)} have a handshake the filter recognises at once; offer VLESS+Reality "
                          "(`admin engine reality on`) to users who are blocked.",
                    "fa": f"دست‌دهی {' و '.join(old)} برای فیلتر شناخته‌شده است؛ برای کاربرانی که مسدود می‌شوند "
                          "VLESS+Reality را فعال کنید (`admin engine reality on`)."})
    return out


def report_lines(findings, lang="en"):
    mark = {"ok": "✓", "warn": "!", "info": "·"}
    return [f"{mark.get(f['level'], '·')} {f[lang]}" for f in findings]
