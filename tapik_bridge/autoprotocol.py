"""Automatic protocol choice (roadmap phase 7.1).

Orders the user's own profiles by what the doctor saw on this network. It never invents a profile,
never changes a saved one and never adds a direct (unprotected) route: the result is only an order
to try, with the reason for each move.

    order = rank(profiles, report["verdict"])     # profiles: [{"name", "protocol", "port", ...}]
    order[0]["profile"], order[0]["why"]

Rules (all deterministic):
- UDP/QUIC dropped: WireGuard, Hysteria2, TUIC, L2TP/IPsec and UDP OpenVPN go to the end.
- SNI DPI or a blocked name: protocols with a recognisable handshake (OpenVPN, SSTP, L2TP, PPTP)
  move down; the Tapik Bridge (TLS that looks like HTTPS) and VLESS+Reality move up; Tor moves
  above the recognisable ones.
- Ports other than 443 filtered: profiles on another port move down.
- Bridge unreachable or its TLS cut: Tapik Bridge profiles move down (Tor and others first);
  when only split ClientHellos pass, the Bridge stays but the split mode is suggested.
"""

UDP_PROTOCOLS = {"wireguard", "hysteria2", "tuic", "l2tp"}
SIGNATURE_PROTOCOLS = {"openvpn", "sstp", "l2tp", "pptp"}
STEALTH_PROTOCOLS = {"tapik bridge", "reality"}

PENALTY = {"udp_blocked": 100, "signature_dpi": 40, "port_filtered": 30, "bridge_unreachable": 60}
BONUS = {"stealth_dpi": 20, "tor_dpi": 10}


def kind(profile):
    """Normalized protocol name of a profile from any client (Windows names, Android kinds, links)."""
    proto = str(profile.get("protocol") or profile.get("kind") or "").strip().lower()
    link = str(profile.get("proxy_link") or profile.get("link") or "").lower()
    if proto in ("tapik", "tapik bridge", "bridge"):
        transport = str(profile.get("bridge_transport") or profile.get("transport") or "tapik").lower()
        return "wireguard" if transport == "wireguard" else "tapik bridge"
    if proto in ("vless / trojan link", "vless", "trojan", "link") or link:
        if "security=reality" in link or profile.get("reality"):
            return "reality"
        for scheme in ("hysteria2", "hy2", "tuic", "wireguard", "wg"):
            if link.startswith(scheme + "://"):
                return {"hy2": "hysteria2", "wg": "wireguard"}.get(scheme, scheme)
        return "vless"
    if proto.startswith("tor"):
        return "tor"
    if proto.startswith("l2tp"):
        return "l2tp"
    for name in ("wireguard", "openvpn", "sstp", "pptp", "hysteria2", "tuic", "socks5", "http"):
        if proto.startswith(name):
            return name
    return proto or "unknown"


def _udp(profile, k):
    if k in UDP_PROTOCOLS:
        return True
    if k == "openvpn":
        conf = str(profile.get("ovpn") or profile.get("config") or profile.get("wgConf") or "").lower()
        return "proto udp" in conf or str(profile.get("proto", "")).lower() == "udp"
    return False


def _port(profile):
    try:
        return int(profile.get("port") or 0)
    except (TypeError, ValueError):
        return 0


def rank(profiles, verdict):
    """[{"profile", "kind", "score", "why": [...]}] best first. `verdict` is report["verdict"]
    (or the same dict with "flags", "advice" and "bridge")."""
    flags = verdict.get("flags") or {}
    advice = verdict.get("advice") or {}
    bridge = (verdict.get("bridge") or {}).get("status", "unknown")
    dpi = bool(flags.get("sni_dpi") or flags.get("name_blocked"))
    udp_blocked = bool(flags.get("quic_blocked") or advice.get("avoid_udp"))
    ports_filtered = bool(flags.get("alt_ports_blocked") or advice.get("use_port_443"))
    split = list(advice.get("split_modes") or [])
    out = []
    for index, profile in enumerate(profiles):
        k = kind(profile)
        score, why = 0, []
        if udp_blocked and _udp(profile, k):
            score -= PENALTY["udp_blocked"]
            why.append("UDP/QUIC is dropped on this network")
        if dpi and k in SIGNATURE_PROTOCOLS:
            score -= PENALTY["signature_dpi"]
            why.append("its handshake is easy for DPI to recognise")
        if dpi and k in STEALTH_PROTOCOLS:
            score += BONUS["stealth_dpi"]
            why.append("looks like ordinary HTTPS to DPI")
        if dpi and k == "tor":
            score += BONUS["tor_dpi"]
            why.append("Tor bridges are built for DPI")
        port = _port(profile)
        if ports_filtered and port and port != 443 and k not in ("tor",):
            score -= PENALTY["port_filtered"]
            why.append(f"port {port} is filtered here; 443 works")
        if k == "tapik bridge" and bridge in ("unreachable", "blocked_tls"):
            if bridge == "blocked_tls" and split:
                why.append("Bridge TLS is cut unless the ClientHello is split: use " + split[0])
            else:
                score -= PENALTY["bridge_unreachable"]
                why.append("the Bridge did not answer the doctor")
        out.append({"profile": profile, "kind": k, "score": score, "why": why, "index": index,
                    "fragment": split[0] if k == "tapik bridge" and split else None})
    out.sort(key=lambda r: (-r["score"], r["index"]))
    for r in out:
        r.pop("index")
    return out


def explain(order, limit=5):
    lines = []
    for i, r in enumerate(order[:limit], 1):
        name = r["profile"].get("name") or r["kind"]
        reason = "; ".join(r["why"]) or "no problem seen"
        lines.append(f"{i}. {name} ({r['kind']}): {reason}")
    return "\n".join(lines)
