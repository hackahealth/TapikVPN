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
from .sitehistory import HistoryError, append_report, compare_entries, import_report, read_history
from .sitehistory_summary import summarize
from .configtest import ConfigTestError, config_exit_code, direct_endpoint, profile_endpoint, run_configtest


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
    p.add_argument("--site-history", metavar="FILE.json", help="opt-in local Site Check history; list when used alone")
    p.add_argument("--site-import", metavar="REPORT.json", help="import one strictly validated redacted report")
    p.add_argument("--site-summary", action="store_true", help="offline bounded history statistics and ordered observations (redacted JSON)")
    p.add_argument("--site-compare", nargs=2, type=int, metavar=("FIRST_ID", "SECOND_ID"),
                   help="compare two local history entries (target/path identity is unknown)")
    p.add_argument("--config-test", metavar="PROFILE.json", help="preview one existing profile (no connection)")
    p.add_argument("--config-profile", type=int, metavar="INDEX", help="1-based index in a Windows profile list")
    p.add_argument("--config-host", metavar="HOST", help="preview one explicit public endpoint")
    p.add_argument("--config-port", metavar="PORT", help="explicit TCP endpoint port")
    p.add_argument("--config-tls", action="store_true", help="verify TLS on explicit endpoint")
    p.add_argument("--config-sni", metavar="NAME", help="explicit TLS verification hostname")
    p.add_argument("--config-probe", action="store_true", help="consent to bounded endpoint checks of an authorized target")
    p.add_argument("--config-attempts", type=int, default=None, metavar="COUNT", help="1–3 TCP attempts (default 2)")
    p.add_argument("--config-timeout", type=float, default=None, metavar="SECONDS", help="1–20 second budget (default 15)")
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
    profile = getattr(args, "config_test", None)
    index = getattr(args, "config_profile", None)
    host = getattr(args, "config_host", None)
    port = getattr(args, "config_port", None)
    tls = getattr(args, "config_tls", False)
    sni = getattr(args, "config_sni", None)
    consent = getattr(args, "config_probe", False)
    attempts = getattr(args, "config_attempts", None)
    config_timeout = getattr(args, "config_timeout", None)
    if tls or consent or any(v is not None for v in (profile, index, host, port, sni, attempts, config_timeout)):
        incompatible = ("bridge", "sni", "quick", "groups", "iface", "source", "targets",
                        "html", "bundle", "proxy", "no_redact", "site_check", "site_history",
                        "site_import", "site_compare", "site_timeout", "site_summary")
        if any(getattr(args, field, None) is not None and getattr(args, field, None) is not False
               for field in incompatible):
            raise SystemExit("Config Test cannot be combined with general doctor or Site Check/history")
        try:
            if profile is not None:
                if any(v is not None for v in (host, port, sni)) or tls:
                    raise ConfigTestError("select a profile or explicit endpoint, not both")
                endpoint = profile_endpoint(profile, index)
            else:
                if host is None or port is None or index is not None:
                    raise ConfigTestError("select one explicit host and port, or one profile")
                endpoint = direct_endpoint(host, port, tls, sni)
            result = run_configtest(endpoint, consent=consent,
                                    attempts=2 if attempts is None else attempts,
                                    timeout=15 if config_timeout is None else config_timeout)
        except ConfigTestError as exc:
            print("Config Test: " + str(exc), file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return config_exit_code(result)
    site = getattr(args, "site_check", None)
    history = getattr(args, "site_history", None)
    imported = getattr(args, "site_import", None)
    compare = getattr(args, "site_compare", None)
    summary = getattr(args, "site_summary", False)
    timeout = getattr(args, "site_timeout", None)
    if summary or any(value is not None for value in (site, history, imported, compare, timeout)):
        incompatible = ("bridge", "sni", "quick", "groups", "iface", "source", "targets",
                        "html", "bundle", "proxy", "no_redact")
        if any(getattr(args, name, None) for name in incompatible):
            raise SystemExit("Site Check/history cannot be combined with general doctor options")
        if sum(value is not None for value in (site, imported, compare)) + int(summary) > 1:
            raise SystemExit("select only one Site Check, import, summary or comparison operation")
        if timeout is not None and site is None:
            raise SystemExit("--site-timeout requires --site-check")
        if (imported is not None or compare is not None or summary) and history is None:
            raise SystemExit("--site-import, --site-compare and --site-summary require --site-history")
        try:
            if site is not None:
                result = run_sitecheck(site, timeout=15 if timeout is None else timeout)
                print(json.dumps(result, indent=2, ensure_ascii=False))
                if history is not None:
                    entry_id = append_report(history, result)
                    print("Site Check history entry: " + str(entry_id), file=sys.stderr)
                return sitecheck_exit_code(result)
            if imported is not None:
                result = {"kind": "site_check_import", "id": import_report(history, imported),
                          "source": "imported_unverified"}
            elif compare is not None:
                result = compare_entries(history, *compare)
            elif summary:
                result = summarize(history)
            elif history is not None:
                result = read_history(history)
            else:
                raise SystemExit("use --site-check or --site-history")
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0
        except HistoryError as exc:
            print("Site Check history: " + str(exc), file=sys.stderr)
            return 2
        except ValueError:
            raise SystemExit("invalid site target or timeout; see --help") from None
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
