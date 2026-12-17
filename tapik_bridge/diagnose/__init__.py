"""TapikVPN doctor: finds why a connection fails (DNS poisoning, SNI/DPI resets, blocked QUIC or
ports, CDN stalls, small path MTU, an unreachable Bridge) instead of a vague error.

    from tapik_bridge.diagnose import run
    report = run(bridge=("203.0.113.5", 443, "example.com"))

Approach and targets are ported with changes from FilterNet
(https://github.com/v7lthronyx1/filternet, MIT, Aiden Azad); see THIRD_PARTY.md.
Only the targets in targets.json (or the `targets` argument) and the Bridge are contacted.
"""

import concurrent.futures
import ipaddress
import json
import os
import platform
import socket
import time

from . import probes, speedtest, verdict, wire

VERSION = 1
GROUPS = ("tiers", "bridge", "dns", "doh", "dot", "ports", "quic", "ntp", "dpi", "cdn", "cloud", "pmtu", "speed")
QUICK_GROUPS = ("tiers", "bridge", "dns", "doh", "ports", "dpi")
OK, WARN, FAIL, SKIP = "ok", "warn", "fail", "skip"


def load_targets(path=None):
    path = path or os.path.join(os.path.dirname(os.path.abspath(__file__)), "targets.json")
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _check(cid, group, status, summary, data=None, hint_en="", hint_fa=""):
    return {"id": cid, "group": group, "status": status, "summary": summary,
            "hint_en": hint_en, "hint_fa": hint_fa, "data": data or {}}


def _is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


# --------------------------------------------------------------------------- groups

def _dns(net, t):
    out = []
    for spec in t["dns"]:
        r = probes.dns_query(net, spec["server"], spec["name"], spec["qtype"], spec["port"], spec["proto"])
        label = f"{spec['proto'].upper()}/{spec['port']} {spec['server']} {spec['name']}"
        if not r["ok"]:
            out.append(_check(spec["id"], "dns", WARN, f"{label}: no answer ({r['error']})", r))
            continue
        if spec["qtype"] == wire.QTYPE_HTTPS:
            status = OK if r["https_rr"] else WARN
            text = f"{r['https_rr']} HTTPS records" if r["https_rr"] else "HTTPS records stripped"
            out.append(_check(spec["id"], "dns", status, f"{label}: {text}", r,
                              "" if status == OK else "A middlebox removes HTTPS (type 65) records.",
                              "" if status == OK else "رکوردهای HTTPS در مسیر حذف می‌شوند."))
            continue
        verdict = wire.classify_dns(r["ips"], t.get("sinkhole_prefixes", ()), t.get("safesearch_ips", ()))
        r["verdict"] = verdict
        if verdict == "OK" or (verdict == "EMPTY" and spec.get("domestic")):
            out.append(_check(spec["id"], "dns", OK, f"{label}: {', '.join(r['ips']) or 'no address'}", r))
        elif verdict == "EMPTY":
            out.append(_check(spec["id"], "dns", WARN, f"{label}: empty answer (rcode {r['rcode']})", r))
        else:
            out.append(_check(spec["id"], "dns", FAIL, f"{label}: {verdict} {', '.join(r['ips'])}".strip(), r,
                              "Plain DNS is poisoned: use bare-IP DoH or the Bridge's DNS.",
                              "DNS عادی مسموم است: از DoH با IP خالی یا DNS بریج استفاده کنید."))
    return out


def _doh(net, t):
    out = []
    name = t.get("doh_reference_name", "x.com")
    for spec in t["doh"]:
        r = probes.doh_query(net, spec["ip"], spec["host"], name, port=spec.get("port", 443),
                             verify=spec.get("verify", True))
        kind = "bare-IP DoH" if spec.get("bare_ip") else "domain DoH"
        if r["ok"]:
            verdict = wire.classify_dns(r["ips"], t.get("sinkhole_prefixes", ()), t.get("safesearch_ips", ()))
            r["verdict"] = verdict
            status = OK if verdict == "OK" else FAIL
            out.append(_check(spec["id"], "doh", status, f"{kind} {spec['host']}: {', '.join(r['ips'])}", r))
        else:
            out.append(_check(spec["id"], "doh", FAIL if spec.get("bare_ip") else WARN,
                              f"{kind} {spec['host']}: {r['error']}", r,
                              "Encrypted DNS to this server is blocked.", "DNS رمزنگاری‌شده به این سرور مسدود است."))
    return out


def _dot(net, t):
    out = []
    for spec in t["dot"]:
        r = probes.tls_handshake(net, spec["ip"], spec["sni"], port=spec.get("port", 853))
        status = OK if r["tls_ok"] else WARN
        detail = "handshake ok" if r["tls_ok"] else ("TCP open, TLS fails" if r["tcp_ok"] else r["error"])
        out.append(_check(spec["id"], "dot", status, f"DoT {spec['ip']}: {detail}", r))
    return out


def _ports(net, t):
    spec = t["ports"]
    ip = spec["fallback_ip"]
    if spec.get("host") and not _is_ip(spec["host"]):
        resolved = probes.doh_query(net, "1.1.1.1", "1.1.1.1", spec["host"], timeout=3.0)
        if resolved["ok"] and resolved["ips"]:
            ip = resolved["ips"][0]
    results = {p: probes.tcp_port(net, ip, p) for p in spec["list"]}
    control = results.get(spec["control"], {"ok": False})
    out = []
    for port, r in results.items():
        if r["ok"]:
            status = OK
        else:
            status = FAIL if control["ok"] and port != spec["control"] else WARN
        hint_en = hint_fa = ""
        if status == FAIL:
            hint_en = f"TCP {port} is filtered while 443 is open: run tunnels on 443."
            hint_fa = f"پورت {port} بسته است ولی ۴۴۳ باز است: تونل را روی ۴۴۳ بگذارید."
        out.append(_check(f"tcp_{port}", "ports", status, f"TCP {port}: {'open' if r['ok'] else r['error']}",
                          {**r, "ip": ip}, hint_en, hint_fa))
    return out


def _quic(net, t):
    out = []
    for spec in t["quic"]:
        r = probes.quic_probe(net, spec["ip"], spec["sni"], spec["alpn"].encode(), spec["port"])
        out.append(_check(spec["id"], "quic", OK if r["ok"] else WARN,
                          f"QUIC {spec['alpn']} UDP/{spec['port']}: {'answered' if r['ok'] else r['error']}", r,
                          "" if r["ok"] else "UDP/QUIC looks dropped: prefer TCP tunnels.",
                          "" if r["ok"] else "UDP/QUIC بسته به نظر می‌رسد: تونل TCP را ترجیح دهید."))
    return out


def _ntp(net, t):
    return [_check(s["id"], "ntp", OK if r["ok"] else WARN, f"NTP {s['ip']}: {'ok' if r['ok'] else r['error']}", r)
            for s in t["ntp"] for r in [probes.ntp_probe(net, s["ip"], port=s.get("port", 123))]]


def _dpi(net, t):
    d = t["dpi"]
    out = []
    trap = probes.tls_probe(net, d["sni_trap"]["ip"], d["sni_trap"]["sni"], port=d["sni_trap"].get("port", 443))
    control = probes.tls_probe(net, d["sni_control"]["ip"], d["sni_control"]["sni"],
                               port=d["sni_control"].get("port", 443))
    injected = control["ok"] and not trap["ok"]
    out.append(_check("sni_trap", "dpi", FAIL if injected else (OK if trap["ok"] else WARN),
                      f"SNI trap: {trap['outcome']} (control {control['outcome']})",
                      {"trap": trap, "control": control},
                      "The same server answers one name and resets another: SNI-based DPI." if injected else "",
                      "یک سرور با یک نام جواب می‌دهد و با نام دیگر قطع می‌شود: DPI روی SNI." if injected else ""))
    blocked = d["blocked_name"]
    modes = {m: probes.tls_probe(net, blocked["ip"], blocked["sni"], mode=m, port=blocked.get("port", 443))
             for m in d["modes"]}
    normal_ok = modes.get("normal", {}).get("ok")
    working = [m for m, r in modes.items() if r["ok"] and m != "normal"]
    if normal_ok:
        status, text = OK, "plain ClientHello passes"
    elif working:
        status, text = WARN, "blocked; passes with " + ", ".join(working)
    else:
        status, text = FAIL, "blocked in every mode"
    out.append(_check("sni_modes", "dpi", status, f"{blocked['sni']}: {text}",
                      {"modes": modes, "working": working},
                      "" if normal_ok else "Splitting the ClientHello can get past this DPI.",
                      "" if normal_ok else "تقسیم ClientHello می‌تواند از این DPI عبور کند."))
    http = probes.http_block_probe(net, d["http"]["ip"], d["http"]["host"], t.get("http_block_signatures", ()),
                                   port=d["http"].get("port", 80))
    out.append(_check("http_blockpage", "dpi", FAIL if http["block"] else (OK if http["ok"] else WARN),
                      f"HTTP {d['http']['host']}: {http['block'] or http['status'] or http['error']}", http))
    return out


def _cdn(net, t):
    c = t["cdn"]
    out = []
    healthy = None
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futures = {ip: pool.submit(probes.cdn_stall_probe, net, ip, c["host"], c["path"], c["want_bytes"],
                                   c["stages"], port=c.get("port")) for ip in c["ips"]}
        for ip, fut in futures.items():
            r = fut.result()
            healthy = healthy or (ip if r["ok"] else None)
            out.append(_check(f"cdn_{ip}", "cdn", OK if r["ok"] else FAIL,
                              f"{c['host']} via {ip}: {'complete' if r['ok'] else r['stage'] + ' ' + str(r['error'])}", r,
                              "" if r["ok"] else "Downloads stall on this CDN node: pin a healthy node.",
                              "" if r["ok"] else "دانلود از این گره CDN گیر می‌کند: گره سالم را pin کنید."))
    for item in out:
        item["data"]["healthy_node"] = healthy
    return out


def _cloud(net, t):
    out = []
    for spec in t["cloud"]:
        r = probes.tls_probe(net, spec["ip"], spec["sni"], port=spec.get("port", 443), timeout=3.0)
        out.append(_check(f"cloud_{spec['id']}", "cloud", OK if r["ok"] else WARN,
                          f"{spec['id']}: {r['outcome']}", r,
                          "" if r["ok"] else "This provider is hard to reach: avoid it for the Bridge VPS.",
                          "" if r["ok"] else "این دیتاسنتر در دسترس نیست: برای سرور بریج مناسب نیست."))
    return out


def _pmtu(net, t, runner=None):
    spec = t["pmtu"]
    kwargs = {"runner": runner} if runner else {}
    r = probes.pmtu_probe(spec["target"], spec["payloads"], source=net.iface or net.source_ip, **kwargs)
    if not r["ok"]:
        return [_check("pmtu", "pmtu", SKIP, "path MTU unknown (ping blocked or not allowed)", r)]
    full = r["mtu"] >= 1500
    return [_check("pmtu", "pmtu", OK if full else WARN, f"path MTU {r['mtu']}", r,
                   "" if full else f"Use MTU {min(1280, r['mtu'] - 80)} or less for WireGuard.",
                   "" if full else f"برای WireGuard، MTU را {min(1280, r['mtu'] - 80)} یا کمتر بگذارید.")]


def _tiers(net, t, gateway=None):
    """Three-tier latency: home router/modem, a domestic server, a foreign server (FilterNet's
    fault attribution: local link vs domestic backbone vs international path)."""
    spec = t["tiers"]
    count = spec.get("count", 5)
    out = []
    gw = gateway() if gateway else probes.default_gateway()
    if gw:
        r = probes.tcp_burst(net, gw, spec.get("gateway_port", 80), count, timeout=1.0, accept_refused=True)
        status = OK if r["loss_pct"] < 25 else (WARN if r["ok"] else FAIL)
        out.append(_check("tier_gateway", "tiers", status, _tier_text("Router/modem", r), {**r, "target": gw},
                          "" if status == OK else "Packets are lost before your ISP: check Wi-Fi, cable or antenna.",
                          "" if status == OK else "بسته‌ها قبل از اپراتور گم می‌شوند: وای‌فای، کابل یا آنتن را بررسی کنید."))
    else:
        out.append(_check("tier_gateway", "tiers", SKIP, "Router/modem: default gateway not found"))
    dom = spec["domestic"]
    ip = dom.get("fallback")
    resolved = probes.doh_query(net, "1.1.1.1", "1.1.1.1", dom["host"], timeout=3.0) if dom.get("host") else None
    if resolved and resolved["ok"] and resolved["ips"]:
        ip = resolved["ips"][0]
    r = probes.tcp_burst(net, ip, dom.get("port", 443), count, timeout=2.2)
    status = OK if r["loss_pct"] < 40 else (WARN if r["ok"] else FAIL)
    out.append(_check("tier_domestic", "tiers", status, _tier_text(dom.get("label", "Domestic"), r),
                      {**r, "target": ip},
                      "" if status == OK else "Domestic servers are hard to reach too: the ISP network itself is congested.",
                      "" if status == OK else "سرورهای داخلی هم مشکل دارند: خود شبکهٔ اپراتور شلوغ یا مختل است."))
    foreign = spec["foreign"]
    r = probes.tcp_burst(net, foreign["ip"], foreign.get("port", 443), count, timeout=2.5)
    status = OK if r["loss_pct"] < 25 else (WARN if r["ok"] else FAIL)
    out.append(_check("tier_foreign", "tiers", status, _tier_text(foreign.get("label", "Foreign"), r),
                      {**r, "target": foreign["ip"]},
                      "" if status == OK else "The international path loses packets.",
                      "" if status == OK else "مسیر بین‌الملل بسته گم می‌کند."))
    return out


def _tier_text(label, r):
    if not r["ok"]:
        return f"{label}: unreachable ({r['error']})"
    return f"{label}: p50 {r['p50_ms']} ms, jitter {r['jitter_ms']} ms, loss {r['loss_pct']}%"


def _speed_text(row):
    single, multi = row["single"], row["multi"]
    if not single["ok"]:
        return f"{row['label']} [{row['path']}]: no data ({single['error']})"
    text = f"{row['label']} [{row['path']}]: 1 stream {single['mbps']} Mbps"
    if multi.get("ok"):
        text += f", {row['streams']} streams {multi['mbps']} Mbps"
    up = row.get("upload")
    if up:
        text += f", upload {up['mbps']} Mbps" if up["ok"] else f", upload failed ({up['error']})"
    return text


def _speed(net, t, proxy=None):
    """Download 1 vs N streams (per-flow shaping), adaptive upload, and the same through the Tapik
    client's SOCKS5 port so the raw path and the Bridge can be compared."""
    spec = t.get("speed")
    if not spec:
        return [_check("speed", "speed", SKIP, "no speed targets")]
    kw = {"streams": spec.get("streams", 4), "seconds": spec.get("seconds", 4), "warmup": spec.get("warmup", 0.5)}
    floor = spec.get("min_ok_mbps", 1.0)
    raw = speedtest.Direct(net)
    rows = [("speed_domestic", speedtest.measure(raw, spec["domestic"], **kw)),
            ("speed_foreign", speedtest.measure(raw, spec["foreign"], with_upload=(spec.get("upload") or {}).get("url"), **kw))]
    if proxy:
        rows.append(("speed_bridge", speedtest.measure(proxy, {**spec["foreign"], "label": spec["foreign"].get("label", "Foreign") + " via Tapik"}, **kw)))
    out = []
    for cid, row in rows:
        best = max(row["single"].get("mbps") or 0, row["multi"].get("mbps") or 0)
        if not row["single"]["ok"]:
            status = FAIL if cid == "speed_bridge" else WARN
        elif row["throttled"] or best < floor:
            status = WARN
        else:
            status = OK
        hint_en = hint_fa = ""
        if row["throttled"]:
            hint_en = "Each connection is shaped: several parallel connections are faster than one."
            hint_fa = "سرعت هر اتصال جداگانه محدود می‌شود: چند اتصال موازی از یک اتصال سریع‌تر است."
        elif status != OK and cid == "speed_bridge":
            hint_en = "Little or no traffic passes through the Bridge: check the client connection and the server's bandwidth."
            hint_fa = "ترافیک کمی از بریج رد می‌شود: اتصال کلاینت و پهنای باند سرور را بررسی کنید."
        out.append(_check(cid, "speed", status, _speed_text(row), row, hint_en, hint_fa))
    return out


def _bridge(net, t, bridge):
    if not bridge:
        return [_check("bridge", "bridge", SKIP, "no Bridge given")]
    host, port, sni = bridge
    out = []
    if _is_ip(host):
        ips = [host]
    else:
        plain = []
        try:
            plain = sorted({a[4][0] for a in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})
        except OSError:
            pass
        doh = probes.doh_query(net, "1.1.1.1", "1.1.1.1", host)
        ips = doh["ips"] or plain
        poisoned = bool(plain) and bool(doh["ips"]) and not set(plain) & set(doh["ips"])
        out.append(_check("bridge_dns", "bridge", FAIL if poisoned else (OK if ips else FAIL),
                          f"{host}: system {', '.join(plain) or '-'} / DoH {', '.join(doh['ips']) or '-'}",
                          {"system": plain, "doh": doh["ips"]},
                          "The system resolver returns another address for the Bridge: use its IP." if poisoned else "",
                          "DNS سیستم آدرس دیگری برای بریج می‌دهد: از IP بریج استفاده کنید." if poisoned else ""))
        if not ips:
            return out
    ip = ips[0]
    hs = probes.tls_handshake(net, ip, sni or host, port=port, timeout=5.0)
    if hs["tls_ok"]:
        status, text = OK, f"TLS ok ({hs['version']}, {hs['ms']} ms)"
    elif hs["tcp_ok"]:
        status, text = FAIL, f"TCP open, TLS fails: {hs['error']}"
    else:
        status, text = FAIL, f"unreachable: {hs['error']}"
    out.append(_check("bridge_tls", "bridge", status, f"Bridge {ip}:{port} {text}", {**hs, "ip": ip},
                      "" if status == OK else "The Bridge port is blocked or the server is down: check the port and firewall.",
                      "" if status == OK else "پورت بریج بسته است یا سرور خاموش است: پورت و فایروال را بررسی کنید."))
    if not hs["tls_ok"] and hs["tcp_ok"]:
        modes = {m: probes.tls_probe(net, ip, sni or host, mode=m, port=port) for m in t["dpi"]["modes"]}
        working = [m for m, r in modes.items() if r["ok"]]
        out.append(_check("bridge_modes", "bridge", WARN if working else FAIL,
                          "ClientHello to the Bridge passes with: " + (", ".join(working) or "none"),
                          {"modes": modes, "working": working}))
    return out


RUNNERS = {"dns": _dns, "doh": _doh, "dot": _dot, "ports": _ports, "quic": _quic, "ntp": _ntp, "dpi": _dpi,
           "cdn": _cdn, "cloud": _cloud, "pmtu": _pmtu}


def run(bridge=None, groups=None, quick=False, iface=None, source_ip=None, targets=None, progress=None,
        pmtu_runner=None, gateway=None, proxy=None):
    """Run the selected groups in parallel. bridge = (host, port, sni or None);
    proxy = speedtest.Socks5 for the "through Tapik" speed row (the local client, 127.0.0.1:10808)."""
    targets = targets or load_targets()
    groups = [g for g in (groups or (QUICK_GROUPS if quick else GROUPS)) if g in GROUPS]
    net = probes.Net(iface=iface, source_ip=source_ip)
    started = time.time()
    checks = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futures = {}
        for g in groups:
            if g == "bridge":
                futures[g] = pool.submit(_bridge, net, targets, bridge)
            elif g == "pmtu":
                futures[g] = pool.submit(_pmtu, net, targets, pmtu_runner)
            elif g == "tiers":
                futures[g] = pool.submit(_tiers, net, targets, gateway)
            elif g == "speed":
                continue                          # after the others: it would skew their timings
            else:
                futures[g] = pool.submit(RUNNERS[g], net, targets)
        for g in groups:
            if g == "speed":
                continue
            try:
                checks.extend(futures[g].result())
            except Exception as error:          # a broken group must not hide the others
                checks.append(_check(g, g, SKIP, f"check failed to run: {error.__class__.__name__}"))
            if progress:
                progress(g)
    if "speed" in groups:
        try:
            checks.extend(_speed(net, targets, proxy))
        except Exception as error:
            checks.append(_check("speed", "speed", SKIP, f"check failed to run: {error.__class__.__name__}"))
        if progress:
            progress("speed")
    order = {g: i for i, g in enumerate(groups)}
    checks.sort(key=lambda c: order.get(c["group"], len(order)))
    counts = {s: sum(1 for c in checks if c["status"] == s) for s in (OK, WARN, FAIL, SKIP)}
    report = {"tool": "tapik-doctor", "format": VERSION, "started": started,
              "seconds": round(time.time() - started, 1), "system": platform.system(),
              "path": f"iface {iface}" if iface else ("source " + source_ip if source_ip else "default route"),
              "groups": groups, "counts": counts, "checks": checks}
    if bridge:
        report["bridge_names"] = [x for x in (bridge[0], bridge[2]) if x]
    report["verdict"] = verdict.build(report)
    return report


def exit_code(report):
    return 1 if report["counts"].get(FAIL) else 0
