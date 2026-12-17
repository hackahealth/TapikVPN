"""Turns doctor checks into one verdict: health score, severity, root cause (local link, domestic
network, ISP filtering, international path) and settings TapikVPN should use.

Scoring and fault attribution follow FilterNet's pkg/filternet/verdict.go (MIT, Aiden Azad), adapted
to TapikVPN; weights and thresholds are in the tables below, not spread through the rules.
"""

WEIGHTS = {"dns_spoofed": 18, "https_rr_stripped": 7, "dot_blocked": 10, "quic_blocked": 15,
           "domain_doh_blocked": 10, "sni_dpi": 20, "alt_ports_blocked": 5, "cdn_stall": 10, "cloud_blocked": 10}
MAX_PENALTY = 92
SEVERITY = ((65, "EXTREME"), (40, "HIGH"), (15, "MODERATE"), (0, "LOW"))
LIMITS = {"gateway_loss": 25.0, "domestic_loss": 40.0, "foreign_loss": 25.0}
FILTER_DNS = ("SINKHOLE", "FORCED_SAFESEARCH", "PRIVATE_HIJACK")

HEADLINES = {
    "LOCAL_LINK_OR_SIGNAL_WEAK": ("Packets are lost between this device and the router/modem",
                                  "بسته‌ها بین این دستگاه و مودم/آنتن گم می‌شوند؛ مشکل از شبکهٔ محلی است"),
    "DOMESTIC_NETWORK_DEGRADED": ("The ISP network itself is congested: domestic servers fail too",
                                  "خود شبکهٔ اپراتور مختل است: سرورهای داخلی هم در دسترس نیستند"),
    "ISP_FILTERING_CONFIRMED": ("Active ISP filtering confirmed (not your modem or antenna)",
                                "فیلترینگ فعال اپراتور تأیید شد (مشکل از مودم یا آنتن شما نیست)"),
    "INTERNATIONAL_PATH_DEGRADED": ("Domestic network is fine but the international path loses packets",
                                    "شبکهٔ داخلی سالم است اما مسیر بین‌الملل بسته گم می‌کند"),
    "CLEAN_CONNECTION": ("No heavy filtering or DNS forgery seen on this path",
                         "فیلترینگ سنگین یا جعل DNS در این مسیر دیده نشد"),
    "NOT_ENOUGH_DATA": ("Not enough checks ran for a verdict", "بررسی کافی برای نتیجه‌گیری انجام نشد"),
}
BRIDGE_TEXT = {
    "ok": ("The Bridge answers.", "بریج در دسترس است."),
    "dns_poisoned": ("The Bridge name resolves to a wrong address: connect by IP.",
                     "نام بریج به آدرس اشتباه resolve می‌شود: با IP وصل شوید."),
    "blocked_tls": ("The Bridge port is open but TLS is cut (DPI).", "پورت بریج باز است اما TLS قطع می‌شود (DPI)."),
    "unreachable": ("The Bridge is unreachable: port blocked or server down.",
                    "بریج در دسترس نیست: پورت بسته است یا سرور خاموش."),
}


def _by_id(report):
    return {c["id"]: c for c in report["checks"]}


def _group(report, name):
    return [c for c in report["checks"] if c["group"] == name]


def flags(report):
    """Facts from the checks; None where the group that decides it did not run."""
    ran = set(report.get("groups", ()))
    ids = _by_id(report)
    f = {}
    dns = _group(report, "dns") + _group(report, "doh")
    f["dns_spoofed"] = (any(c["data"].get("verdict") in FILTER_DNS or c["status"] == "fail" and c["group"] == "dns"
                            for c in dns) if ran & {"dns", "doh"} else None)
    rr = ids.get("udp53_https_rr")
    f["https_rr_stripped"] = bool(rr and rr["data"].get("ok") and not rr["data"].get("https_rr")) if "dns" in ran else None
    tcp53 = ids.get("tcp53_x")
    f["tcp53_clean"] = bool(f["dns_spoofed"] and tcp53 and tcp53["status"] == "ok") if "dns" in ran else None
    dot = _group(report, "dot")
    f["dot_blocked"] = (bool(dot) and not any(c["data"].get("tls_ok") for c in dot)) if "dot" in ran else None
    doh = _group(report, "doh")
    bare = [c for c in doh if c["id"].startswith("doh_bare")]
    domain = [c for c in doh if not c["id"].startswith("doh_bare")]
    f["bare_ip_doh_works"] = any(c["status"] == "ok" for c in bare) if bare else None
    f["domain_doh_blocked"] = (not any(c["status"] == "ok" for c in domain)) if domain else None
    ports = _group(report, "ports")
    tcp443 = ids.get("tcp_443")
    f["alt_ports_blocked"] = any(c["status"] == "fail" for c in ports) if ports else None
    quic = _group(report, "quic")
    f["quic_blocked"] = (bool(quic) and not any(c["status"] == "ok" for c in quic)
                         and (tcp443 is None or tcp443["status"] == "ok")) if "quic" in ran else None
    trap, modes = ids.get("sni_trap"), ids.get("sni_modes")
    f["sni_dpi"] = (trap is not None and trap["status"] == "fail") if "dpi" in ran else None
    f["name_blocked"] = (modes is not None and modes["status"] != "ok") if "dpi" in ran else None
    outcomes = []
    for c in _group(report, "dpi") + _group(report, "bridge"):
        data = c["data"]
        outcomes += [m.get("outcome") or "" for m in (data.get("modes") or {}).values()]
        outcomes += [(data.get(k) or {}).get("outcome") or "" for k in ("trap", "control")]
    f["inline_http_injected"] = any(o.startswith("RAW_HTTP_") for o in outcomes) if "dpi" in ran else None
    page = ids.get("http_blockpage")
    f["http_blockpage"] = (page is not None and page["status"] == "fail") if "dpi" in ran else None
    f["split_modes_working"] = list((modes or {}).get("data", {}).get("working") or [])
    cdn = _group(report, "cdn")
    f["cdn_stalls"] = sum(1 for c in cdn if c["status"] == "fail") if cdn else None
    f["cdn_healthy_node"] = next((c["data"].get("healthy_node") for c in cdn if c["data"].get("healthy_node")), None)
    cloud = _group(report, "cloud")
    f["cloud_blocked"] = sum(1 for c in cloud if c["status"] != "ok") if cloud else None
    f["cloud_total"] = len(cloud) if cloud else None
    pm = ids.get("pmtu")
    f["path_mtu"] = pm["data"].get("mtu") if pm else None
    for tier in ("gateway", "domestic", "foreign"):
        c = ids.get(f"tier_{tier}")
        f[f"{tier}_loss"] = c["data"].get("loss_pct") if c and c["status"] != "skip" else None
        f[f"{tier}_p50"] = c["data"].get("p50_ms") if c and c["status"] != "skip" else None
    return f


def _bridge_status(report):
    ids = _by_id(report)
    if "bridge_tls" not in ids:
        return {"status": "unknown", "split_modes_working": []}
    dns = ids.get("bridge_dns")
    tls = ids["bridge_tls"]
    modes = (ids.get("bridge_modes") or {}).get("data", {}).get("working") or []
    if tls["status"] == "ok":
        status = "ok"
    elif tls["data"].get("tcp_ok"):
        status = "blocked_tls"
    else:
        status = "unreachable"
    if dns and dns["status"] == "fail" and dns["data"].get("system") and dns["data"].get("doh"):
        status = "dns_poisoned" if status == "ok" else status
    return {"status": status, "split_modes_working": modes}


def build(report):
    f = flags(report)
    hit = {k: bool(f.get(k)) for k in WEIGHTS}
    hit["sni_dpi"] = bool(f.get("sni_dpi") or f.get("inline_http_injected"))
    hit["cdn_stall"] = bool(f.get("cdn_stalls"))
    hit["cloud_blocked"] = bool(f.get("cloud_blocked"))
    penalty = min(MAX_PENALTY, sum(WEIGHTS[k] for k, on in hit.items() if on))
    severity = next(name for limit, name in SEVERITY if penalty >= limit)
    filtering = any(f.get(k) for k in ("dns_spoofed", "sni_dpi", "inline_http_injected", "http_blockpage",
                                       "quic_blocked", "name_blocked")) or bool(f.get("cdn_stalls"))
    gw, dom, ext = f["gateway_loss"], f["domestic_loss"], f["foreign_loss"]
    if gw is not None and gw >= LIMITS["gateway_loss"] and (gw < 100 or (dom is not None and dom >= LIMITS["domestic_loss"])):
        cause = "LOCAL_LINK_OR_SIGNAL_WEAK"
    elif dom is not None and dom >= LIMITS["domestic_loss"]:
        cause = "DOMESTIC_NETWORK_DEGRADED"
    elif filtering:
        cause = "ISP_FILTERING_CONFIRMED"
    elif ext is not None and ext >= LIMITS["foreign_loss"] and dom is not None and dom < LIMITS["domestic_loss"]:
        cause = "INTERNATIONAL_PATH_DEGRADED"
    elif any(f.get(k) is not None for k in ("dns_spoofed", "sni_dpi", "domestic_loss")):
        cause = "CLEAN_CONNECTION"
    else:
        cause = "NOT_ENOUGH_DATA"
    bridge = _bridge_status(report)
    speed = speed_summary(report)
    mtu = f.get("path_mtu")
    advice = {
        "dns": ("bridge" if f.get("dns_spoofed") else "system"),
        "doh_url": "https://1.1.1.1/dns-query" if f.get("bare_ip_doh_works") else None,
        "tcp53_fallback": bool(f.get("tcp53_clean")),
        "avoid_udp": bool(f.get("quic_blocked")),
        "use_port_443": bool(f.get("alt_ports_blocked")),
        "avoid_wireguard": bool(f.get("quic_blocked")),
        "split_modes": (bridge["split_modes_working"] if bridge["status"] == "blocked_tls"
                        else (f["split_modes_working"] if f.get("name_blocked") else [])),
        "wireguard_mtu": min(1280, mtu - 80) if mtu and mtu < 1500 else None,
        "pin_cdn_node": f.get("cdn_healthy_node") if f.get("cdn_stalls") else None,
        "parallel_connections": bool(speed.get("per_flow_throttled")),
    }
    findings_en, findings_fa = [], []

    def add(en, fa):
        findings_en.append(en)
        findings_fa.append(fa)
    if f.get("dns_spoofed"):
        add("Plain DNS (53/5353) returns forged addresses; use the Bridge DNS or bare-IP DoH.",
            "DNS عادی (۵۳/۵۳۵۳) آدرس جعلی می‌دهد؛ از DNS بریج یا DoH با IP خالی استفاده کنید.")
    if f.get("tcp53_clean"):
        add("DNS over TCP/53 still answers correctly.", "DNS روی TCP/53 هنوز جواب درست می‌دهد.")
    if f.get("domain_doh_blocked") and f.get("bare_ip_doh_works"):
        add("DoH by domain name is blocked but bare-IP DoH (https://1.1.1.1/dns-query) works.",
            "DoH با نام دامنه بسته است اما DoH با IP خالی (https://1.1.1.1/dns-query) کار می‌کند.")
    if f.get("sni_dpi"):
        add("SNI-based DPI resets TLS for blocked names.", "DPI روی SNI اتصال TLS نام‌های مسدود را قطع می‌کند.")
    if f.get("inline_http_injected"):
        add("A middlebox injects HTTP responses into TLS connections.", "تجهیزات میانی پاسخ HTTP جعلی داخل اتصال TLS تزریق می‌کنند.")
    if advice["split_modes"]:
        add("Splitting the ClientHello passes: " + ", ".join(advice["split_modes"]) + ".",
            "تقسیم ClientHello عبور می‌کند: " + "، ".join(advice["split_modes"]) + ".")
    if f.get("quic_blocked"):
        add("UDP/QUIC is dropped while TCP/443 works; prefer TCP tunnels.",
            "UDP/QUIC مسدود است ولی TCP/443 کار می‌کند؛ تونل TCP را ترجیح دهید.")
        add("WireGuard (UDP) will probably fail on this network: use the Tapik Bridge TLS transport instead.",
            "WireGuard (UDP) در این شبکه احتمالاً کار نمی‌کند: به‌جای آن از اتصال TLS بریج Tapik استفاده کنید.")
    if f.get("alt_ports_blocked"):
        add("Ports other than 443 are filtered; run the Bridge on 443.",
            "پورت‌های غیر از ۴۴۳ فیلتر هستند؛ بریج را روی ۴۴۳ اجرا کنید.")
    if f.get("cdn_stalls"):
        add(f"{f['cdn_stalls']} CDN node(s) stall mid-download; healthy: {f.get('cdn_healthy_node') or 'none'}.",
            f"{f['cdn_stalls']} گره CDN وسط دانلود گیر می‌کند؛ گره سالم: {f.get('cdn_healthy_node') or 'هیچ'}.")
    if advice["wireguard_mtu"]:
        add(f"Path MTU is {mtu}; use WireGuard MTU {advice['wireguard_mtu']}.",
            f"MTU مسیر {mtu} است؛ MTU وایرگارد را {advice['wireguard_mtu']} بگذارید.")
    if bridge["status"] not in ("ok", "unknown"):
        en, fa = BRIDGE_TEXT[bridge["status"]]
        add(en, fa)
    if speed.get("per_flow_throttled"):
        add("Each connection is speed-limited: parallel connections are faster than one.",
            "سرعت هر اتصال جدا محدود می‌شود: چند اتصال موازی سریع‌تر از یک اتصال است.")
    if speed.get("bottleneck") == "bridge":
        add("Through Tapik is much slower than the raw path: the Bridge server or its link is the bottleneck.",
            "سرعت از راه Tapik خیلی کمتر از مسیر خام است: گلوگاه سرور بریج یا اینترنت آن است.")
    elif speed.get("bottleneck") == "international":
        add("Foreign downloads are much slower than domestic ones: the international link is the bottleneck.",
            "دانلود خارجی خیلی کندتر از داخلی است: گلوگاه مسیر بین‌الملل است.")
    en, fa = HEADLINES[cause]
    return {"root_cause": cause, "health_score": 100 - penalty, "severity": severity,
            "headline_en": en, "headline_fa": fa, "bridge": bridge, "speed": speed, "flags": f, "advice": advice,
            "findings_en": findings_en, "findings_fa": findings_fa}


def _best(row):
    if not row or not row["data"].get("single", {}).get("ok"):
        return None
    d = row["data"]
    return max(d["single"].get("mbps") or 0, (d.get("multi") or {}).get("mbps") or 0)


def speed_summary(report, ratio=0.5):
    """Mbps per row and where the bottleneck is: "bridge" when through Tapik is under half the raw
    foreign speed, "international" when foreign is under half of domestic."""
    ids = _by_id(report)
    dom, ext, via = (_best(ids.get(k)) for k in ("speed_domestic", "speed_foreign", "speed_bridge"))
    if dom is None and ext is None and via is None:
        return {}
    throttled = any(ids[k]["data"].get("throttled") for k in ("speed_domestic", "speed_foreign", "speed_bridge") if k in ids)
    bottleneck = None
    if via is not None and ext and via < ext * ratio:
        bottleneck = "bridge"
    elif ext is not None and dom and ext < dom * ratio:
        bottleneck = "international"
    return {"domestic_mbps": dom, "foreign_mbps": ext, "bridge_mbps": via,
            "per_flow_throttled": throttled, "bottleneck": bottleneck}
