"""python -m tapik_bridge.diagnose [--bridge HOST[:PORT]] [--sni NAME] [--quick] [--json] [--iface IF]"""
import argparse
import json
import sys

from . import GROUPS, exit_code, load_targets, run
from . import report_html
from .bundle import write_bundle
from .speedtest import Socks5
from .redact import redact_report
from .text import format_report, format_verdict
from .sitecheck import run_sitecheck, sitecheck_exit_code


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
    p.add_argument("--site-check", metavar="DOMAIN", help="one public HTTP(S) origin; redacted JSON evidence only")
    p.add_argument("--site-timeout", type=float, default=None, metavar="SECONDS",
                   help="total site-check timeout (1–20 seconds, default 15)")
    p.add_argument("--bridge", help="Bridge address HOST[:PORT] to test")
    p.add_argument("--sni", help="TLS name of the Bridge (default: its host)")
    p.add_argument("--quick", action="store_true", help="only tiers, bridge, DNS, DoH, ports and DPI (no speed test)")
    p.add_argument("--groups", help="comma list: " + ",".join(GROUPS))
    p.add_argument("--iface", help="send probes out of this interface (Linux), e.g. the physical one")
    p.add_argument("--source", help="send probes from this local address")
    p.add_argument("--targets", help="alternative targets.json")
    p.add_argument("--lang", choices=("fa", "en"), default="fa")
    p.add_argument("--json", action="store_true", help="machine-readable output (redacted)")
    p.add_argument("--html", metavar="FILE", help="also write a self-contained HTML report (redacted)")
    p.add_argument("--bundle", metavar="ZIP", help="also write a support bundle: report + network state (redacted)")
    p.add_argument("--proxy", metavar="SOCKS5",
                   help="also measure speed through this SOCKS5 proxy, e.g. the Tapik client: socks5://127.0.0.1:10808")
    p.add_argument("--no-redact", action="store_true", help="keep addresses and the Bridge name in saved output")


def main_with(args, bridge=None):
    if getattr(args, "site_check", None) is not None:
        incompatible = ("bridge", "sni", "quick", "groups", "iface", "source", "targets",
                        "html", "bundle", "proxy", "no_redact")
        if any(getattr(args, name, None) for name in incompatible):
            raise SystemExit("site-check is standalone; only --site-timeout and --json are supported")
        try:
            result = run_sitecheck(args.site_check, timeout=15 if args.site_timeout is None else args.site_timeout)
        except ValueError:
            raise SystemExit("invalid site target or timeout; see --help") from None
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return sitecheck_exit_code(result)
    if getattr(args, "site_timeout", None) is not None:
        raise SystemExit("--site-timeout requires --site-check")
    groups = [g.strip() for g in args.groups.split(",")] if args.groups else None
    targets = load_targets(args.targets)
    proxy = Socks5.from_url(args.proxy) if getattr(args, "proxy", None) else None
    report = run(proxy=proxy, bridge=bridge or parse_bridge(args.bridge, args.sni), groups=groups, quick=args.quick,
                 iface=args.iface, source_ip=args.source, targets=targets,
                 progress=None if args.json else (lambda g: print(f"... {g}", file=sys.stderr)))
    shown = report if args.no_redact else redact_report(report, targets)
    if args.json:
        print(json.dumps(shown, indent=2, ensure_ascii=False))
    else:
        print(format_report(report, args.lang))
        print(format_verdict(report, args.lang))
    if args.html:
        with open(args.html, "w", encoding="utf-8") as f:
            f.write(report_html.render(shown, args.lang))
        print(f"HTML report: {args.html}", file=sys.stderr)
    if args.bundle:
        write_bundle(args.bundle, report, targets, redact=not args.no_redact)
        print(f"Support bundle: {args.bundle}", file=sys.stderr)
    return exit_code(report)


def main(argv=None):
    return main_with(build_parser().parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
