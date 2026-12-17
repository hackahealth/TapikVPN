#!/usr/bin/env python3
"""Build downloads/ir-routing.json (Iran direct routing list) from the RIPE NCC delegated statistics.

    python bin/gen_ir_routes.py [--source FILE_OR_URL] [--out downloads/ir-routing.json]

CIDRs: every IPv4/IPv6 block that RIPE NCC lists for country IR (allocated or assigned), merged.
Domains: regions/ir-domains.txt (the .ir suffix and hand-checked domestic services).
Data: RIPE NCC statistics, used under the RIPE NCC terms for its data
(https://www.ripe.net/about-us/legal/ripe-data-repository-terms-and-conditions/).
"""
import argparse
import datetime
import ipaddress
import json
import math
import os
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest"


def parse_delegated(text, country="IR"):
    nets = []
    for line in text.splitlines():
        parts = line.split("|")
        if len(parts) < 7 or parts[1] != country or parts[2] not in ("ipv4", "ipv6"):
            continue
        if parts[6] not in ("allocated", "assigned"):
            continue
        start, value = parts[3], int(parts[4])
        if parts[2] == "ipv4":
            first = ipaddress.IPv4Address(start)
            last = first + value - 1
            nets += ipaddress.summarize_address_range(first, last)
        else:
            nets.append(ipaddress.ip_network(f"{start}/{value}"))
    v4 = list(ipaddress.collapse_addresses(n for n in nets if n.version == 4))
    v6 = list(ipaddress.collapse_addresses(n for n in nets if n.version == 6))
    return [str(n) for n in v4 + v6 if not (n.is_private or n.is_loopback or n.is_multicast or n.is_reserved)]


def read_domains(path):
    with open(path, encoding="utf-8") as f:
        return sorted({line.split("#")[0].strip().lower() for line in f if line.split("#")[0].strip()})


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--source", default=SOURCE)
    p.add_argument("--domains", default=os.path.join(ROOT, "regions", "ir-domains.txt"))
    p.add_argument("--out", default=os.path.join(ROOT, "downloads", "ir-routing.json"))
    args = p.parse_args(argv)
    if "://" in args.source:
        with urllib.request.urlopen(args.source, timeout=120) as r:
            text = r.read().decode("ascii", "replace")
    else:
        with open(args.source, encoding="ascii", errors="replace") as f:
            text = f.read()
    cidrs = parse_delegated(text)
    if len(cidrs) < 100:
        sys.exit(f"only {len(cidrs)} blocks found for IR; source looks wrong, nothing written")
    today = datetime.date.today()
    data = {"version": int(today.strftime("%Y%m%d")), "updated": today.isoformat(), "region": "ir",
            "domains": read_domains(args.domains), "cidrs": cidrs,
            "source": "RIPE NCC delegated statistics (country IR) + regions/ir-domains.txt",
            "notes": "Destinations routed directly when the user turns on 'Iran direct'. Off by default."}
    old = None
    if os.path.exists(args.out):
        with open(args.out, encoding="utf-8") as f:
            old = json.load(f)
    if old and {k: v for k, v in old.items() if k not in ("version", "updated")} == \
            {k: v for k, v in data.items() if k not in ("version", "updated")}:
        print("unchanged")
        return 0
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(data, f, separators=(",", ":"))
        f.write("\n")
    v4 = sum(1 for c in cidrs if ":" not in c)
    print(f"wrote {args.out}: {len(data['domains'])} domains, {v4} IPv4 + {len(cidrs) - v4} IPv6 blocks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
