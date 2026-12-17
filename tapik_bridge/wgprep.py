"""Prepare a WireGuard .conf for a filtered network (roadmap phase 5.2, idea from FilterNet's wg-prepare,
https://github.com/v7lthronyx1/filternet, MIT, Aiden Azad).

- MTU: a missing or too large MTU becomes 1280 (or a measured value), since a too large MTU silently
  drops big packets on many Iranian links;
- PersistentKeepalive 25 when missing (keeps NAT and filter state, faster recovery);
- duplicate DNS entries and names that are not addresses are dropped (WireGuard apps reject them);
- an Endpoint given as a name can be resolved through bare-IP DoH, so a poisoned system resolver
  cannot send the tunnel to a sinkhole. The original name is kept as a comment.

Everything else is copied unchanged, comments included.

    python -m tapik_bridge.wgprep in.conf [-o out.conf] [--mtu 1280] [--keepalive 25] [--resolve]
"""

import argparse
import ipaddress
import sys

SAFE_MTU = 1280
MAX_MTU = 1420
DEFAULT_KEEPALIVE = 25


def _is_ip(text):
    try:
        ipaddress.ip_address(text.strip("[]"))
        return True
    except ValueError:
        return False


def _split(line):
    key, sep, value = line.partition("=")
    return key.strip().lower(), value.strip(), bool(sep)


def prepare(text, mtu=None, keepalive=DEFAULT_KEEPALIVE, resolve=None):
    """Returns (new_text, notes). `mtu`: force this MTU (e.g. from the doctor's path MTU);
    `resolve(name) -> [ip, ...]`: used for a name Endpoint (None = leave names alone)."""
    lines = text.replace("\r\n", "\n").split("\n")
    out, notes = [], []
    section = None
    seen = {"interface": set(), "peer": set()}
    iface_end = None
    peer_ends = []
    for raw in lines:
        stripped = raw.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            if section == "peer":
                peer_ends.append(len(out))
            section = stripped[1:-1].strip().lower()
            if section == "interface":
                seen["interface"] = set()
            elif section == "peer":
                seen["peer"] = set()
            out.append(raw)
            if section == "interface":
                iface_end = len(out)
            continue
        key, value, has_value = _split(stripped)
        if section == "interface" and has_value and not stripped.startswith(("#", ";")):
            seen["interface"].add(key)
            if key == "mtu":
                current = int(value) if value.isdigit() else 0
                target = mtu or (SAFE_MTU if not current or current > MAX_MTU else current)
                if target != current:
                    notes.append(f"MTU {current or '-'} -> {target}")
                out.append(f"MTU = {target}")
                iface_end = len(out)
                continue
            if key == "dns":
                entries, kept = [d.strip() for d in value.split(",") if d.strip()], []
                for d in entries:
                    if d not in kept and _is_ip(d):
                        kept.append(d)
                dropped = [d for d in entries if d not in kept]
                if dropped:
                    notes.append("DNS dropped: " + ", ".join(dropped))
                if kept:
                    out.append("DNS = " + ", ".join(kept))
                    iface_end = len(out)
                continue
        if section == "peer" and has_value and not stripped.startswith(("#", ";")):
            seen["peer"].add(key)
            if key == "persistentkeepalive" and keepalive and value in ("", "0"):
                out.append(f"PersistentKeepalive = {keepalive}")
                notes.append(f"PersistentKeepalive 0 -> {keepalive}")
                continue
            if key == "endpoint" and resolve:
                host, _, port = value.rpartition(":")
                host = host.strip("[]")
                if host and port.isdigit() and not _is_ip(host):
                    try:
                        ips = [ip for ip in resolve(host) if _is_ip(ip)]
                    except Exception as error:          # keep the name; the client can still try it
                        ips = []
                        notes.append(f"Endpoint {host}: not resolved ({error.__class__.__name__})")
                    if ips:
                        ip = ips[0]
                        out.append(f"# Endpoint = {value}")
                        out.append(f"Endpoint = {'[' + ip + ']' if ':' in ip else ip}:{port}")
                        notes.append(f"Endpoint {host} -> {ip} (DoH)")
                        continue
        out.append(raw)
        if section == "interface" and stripped:
            iface_end = len(out)
    if section == "peer":
        peer_ends.append(len(out))
    # Add what was missing: MTU in [Interface], PersistentKeepalive in the last [Peer].
    inserts = []
    if iface_end is not None and "mtu" not in seen["interface"]:
        target = mtu or SAFE_MTU
        inserts.append((iface_end, f"MTU = {target}"))
        notes.append(f"MTU - -> {target}")
    if peer_ends and keepalive and "persistentkeepalive" not in seen["peer"]:
        end = peer_ends[-1]
        while end > 0 and not out[end - 1].strip():
            end -= 1
        inserts.append((end, f"PersistentKeepalive = {keepalive}"))
        notes.append(f"PersistentKeepalive - -> {keepalive}")
    for index, line in sorted(inserts, reverse=True):
        out.insert(index, line)
    return "\n".join(out), notes


def doh_resolver(timeout=4.0):
    """resolve(name) through bare-IP DoH (1.1.1.1, then 8.8.8.8), using the doctor's probe."""
    from .diagnose import probes

    def resolve(name):
        net = probes.Net()
        for ip in ("1.1.1.1", "8.8.8.8"):
            r = probes.doh_query(net, ip, ip, name, timeout=timeout)
            if r.get("ok") and r.get("ips"):
                return r["ips"]
        raise LookupError(f"DoH could not resolve {name}")
    return resolve


def main(argv=None):
    p = argparse.ArgumentParser(prog="wgprep", description="Prepare a WireGuard .conf for a filtered network")
    p.add_argument("conf")
    p.add_argument("-o", "--output", help="write here (default: print)")
    p.add_argument("--mtu", type=int, help="force this MTU (1280-1500)")
    p.add_argument("--keepalive", type=int, default=DEFAULT_KEEPALIVE, help="0 = leave as is")
    p.add_argument("--resolve", action="store_true", help="resolve a name Endpoint through bare-IP DoH")
    args = p.parse_args(argv)
    if args.mtu is not None and not 1280 <= args.mtu <= 1500:
        p.error("--mtu must be 1280-1500")
    with open(args.conf, encoding="utf-8") as f:
        text, notes = prepare(f.read(), args.mtu, args.keepalive, doh_resolver() if args.resolve else None)
    for note in notes:
        print("[wgprep] " + note, file=sys.stderr)
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
