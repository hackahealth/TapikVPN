"""Plain-text rendering of a doctor report."""

MARK = {"ok": "OK  ", "warn": "WARN", "fail": "FAIL", "skip": "SKIP"}
TITLES = {"bridge": "Bridge", "dns": "DNS", "doh": "DoH", "dot": "DoT", "ports": "Ports", "quic": "QUIC/UDP",
          "ntp": "NTP", "dpi": "DPI", "cdn": "CDN", "cloud": "Cloud", "pmtu": "Path MTU"}


def format_report(report, lang="fa"):
    lines = []
    for group in report["groups"]:
        items = [c for c in report["checks"] if c["group"] == group]
        if not items:
            continue
        lines.append(f"== {TITLES.get(group, group)}")
        for c in items:
            lines.append(f"  [{MARK[c['status']]}] {c['summary']}")
            hint = c["hint_fa"] if lang == "fa" else c["hint_en"]
            if hint and c["status"] in ("warn", "fail"):
                lines.append(f"         -> {hint}")
    n = report["counts"]
    lines.append(f"{n['ok']} ok, {n['warn']} warn, {n['fail']} fail, {n['skip']} skipped "
                 f"in {report['seconds']} s ({report['path']})")
    return "\n".join(lines)
