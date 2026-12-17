"""Support bundle: one zip with the doctor report (JSON, HTML, text) and the network state of this
computer (routes, rules, DNS, firewall), all redacted. Replaces FilterNet's scripts/diagnose-vpn.sh."""

import json
import platform
import subprocess
import sys
import zipfile

from . import report_html
from .redact import Redactor, bridge_secrets, redact_report
from .text import format_report

LINUX = [["ip", "-br", "addr"], ["ip", "-4", "route"], ["ip", "-6", "route"], ["ip", "-4", "rule"],
         ["ip", "link"], ["cat", "/etc/resolv.conf"], ["resolvectl", "status"], ["nft", "list", "ruleset"],
         ["systemctl", "--no-pager", "status", "tapik-linux"]]
WINDOWS = [["route", "print"], ["ipconfig", "/all"], ["netsh", "interface", "ipv4", "show", "subinterfaces"],
           ["netsh", "advfirewall", "show", "allprofiles", "state"], ["netsh", "winhttp", "show", "proxy"]]
DROP_LINES = ("host name", "hostname", "computer name")


def commands(system=None):
    system = (system or platform.system()).lower()
    return WINDOWS if system.startswith("win") else LINUX


def collect(cmds, runner=subprocess.run):
    parts = []
    for cmd in cmds:
        try:
            p = runner(cmd, capture_output=True, text=True, timeout=15,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0)
            body = (p.stdout or "") + (("\n" + p.stderr) if p.stderr else "")
        except (OSError, subprocess.SubprocessError) as error:
            body = f"(not available: {error.__class__.__name__})"
        lines = [ln for ln in body.splitlines() if not ln.strip().lower().startswith(DROP_LINES)]
        parts.append("$ " + " ".join(cmd) + "\n" + "\n".join(lines))
    return "\n\n".join(parts) + "\n"


def write_bundle(path, report, targets, runner=subprocess.run, system=None, redact=True, extra_secrets=()):
    """Write the zip; returns the list of member names."""
    shown = redact_report(report, targets, extra_secrets) if redact else report
    state = collect(commands(system), runner)
    if redact:
        state = Redactor(targets, bridge_secrets(report) | set(extra_secrets)).text(state)
    members = {
        "report.json": json.dumps(shown, indent=2, ensure_ascii=False),
        "report.html": report_html.render(shown),
        "report.txt": format_report(shown, "fa") + "\n\n" + format_report(shown, "en") + "\n",
        "system.txt": state,
        "README.txt": ("TapikVPN doctor support bundle.\n"
                       + ("Personal addresses, the Bridge name and MAC addresses were removed.\n" if redact
                          else "NOT redacted: contains your addresses and Bridge name.\n")
                       + "SHA-256 of report.json content: " + report_html.digest(shown) + "\n"),
    }
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in members.items():
            z.writestr(name, text)
    return list(members)
