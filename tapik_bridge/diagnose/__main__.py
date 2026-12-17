"""python -m tapik_bridge.diagnose [--bridge HOST[:PORT]] [--sni NAME] [--quick] [--json] [--iface IF]"""
import argparse
import json
import sys

from . import GROUPS, exit_code, load_targets, run
from .text import format_report


def parse_bridge(text, sni=None):
    if not text:
        return None
    host, _, port = text.rpartition(":") if text.count(":") == 1 else (text, "", "")
    if text.startswith("["):                              # [ipv6]:port
        host, _, port = text[1:].partition("]:")
    return (host or text, int(port or 443), sni)


def build_parser(prog="tapik-doctor"):
    p = argparse.ArgumentParser(prog=prog, description="Find why the connection fails (DNS, DPI, ports, QUIC, MTU, Bridge)")
    add_arguments(p)
    return p


def add_arguments(p):
    p.add_argument("--bridge", help="Bridge address HOST[:PORT] to test")
    p.add_argument("--sni", help="TLS name of the Bridge (default: its host)")
    p.add_argument("--quick", action="store_true", help="only bridge, DNS, DoH, ports and DPI")
    p.add_argument("--groups", help="comma list: " + ",".join(GROUPS))
    p.add_argument("--iface", help="send probes out of this interface (Linux), e.g. the physical one")
    p.add_argument("--source", help="send probes from this local address")
    p.add_argument("--targets", help="alternative targets.json")
    p.add_argument("--lang", choices=("fa", "en"), default="fa")
    p.add_argument("--json", action="store_true", help="machine-readable output")


def main_with(args, bridge=None):
    groups = [g.strip() for g in args.groups.split(",")] if args.groups else None
    report = run(bridge=bridge or parse_bridge(args.bridge, args.sni), groups=groups, quick=args.quick,
                 iface=args.iface, source_ip=args.source, targets=load_targets(args.targets) if args.targets else None,
                 progress=None if args.json else (lambda g: print(f"... {g}", file=sys.stderr)))
    print(json.dumps(report, indent=2, ensure_ascii=False) if args.json else format_report(report, args.lang))
    return exit_code(report)


def main(argv=None):
    return main_with(build_parser().parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
