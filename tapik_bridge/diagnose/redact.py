"""Removes what identifies the user from a doctor report before it is saved or shared: the Bridge
address and name, the router and local addresses, MAC addresses and host names. Addresses of the
public measurement targets, sinkholes and SafeSearch stay, because they are the evidence.
(Same idea as FilterNet's RedactIP / redactSensitiveReportFields, MIT.)"""

import copy
import ipaddress
import re

IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
IPV6 = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")
MAC = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")


def mask_ip(text):
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return text
    if ip.is_loopback or ip.is_unspecified:
        return text
    if ip.version == 4:
        a, b = text.split(".")[:2]
        return f"{a}.{b}.x.x"
    parts = ip.exploded.split(":")
    return f"{parts[0]}:{parts[1]}:xxxx::xxxx"


def target_addresses(targets):
    """Every literal IP address in targets.json (public measurement targets)."""
    found = set()

    def walk(value):
        if isinstance(value, dict):
            for v in value.values():
                walk(v)
        elif isinstance(value, list):
            for v in value:
                walk(v)
        elif isinstance(value, str):
            try:
                found.add(str(ipaddress.ip_address(value)))
            except ValueError:
                pass
    walk(targets)
    return found


class Redactor:
    def __init__(self, targets, secrets=()):
        self.keep = target_addresses(targets) | set(targets.get("safesearch_ips", ()))
        self.keep_prefixes = tuple(targets.get("sinkhole_prefixes", ()))
        self.secrets = sorted({s for s in secrets if s and len(str(s)) >= 3}, key=len, reverse=True)

    def _ip(self, match):
        text = match.group(0)
        try:
            ipaddress.ip_address(text)
        except ValueError:
            return text
        if text in self.keep or text.startswith(self.keep_prefixes):
            return text
        return mask_ip(text)

    def text(self, value):
        for secret in self.secrets:
            value = value.replace(str(secret), "<bridge>")
        value = MAC.sub("xx:xx:xx:xx:xx:xx", value)
        value = IPV4.sub(self._ip, value)
        return IPV6.sub(self._ip, value)

    def value(self, value):
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            return [self.value(v) for v in value]
        if isinstance(value, dict):
            return {k: self.value(v) for k, v in value.items()}
        return value


def bridge_secrets(report):
    """The Bridge host, SNI and resolved addresses found in a report."""
    out = set()
    for check in report.get("checks", ()):
        if check["group"] != "bridge":
            continue
        data = check["data"]
        out.update(x for x in (data.get("ip"), data.get("host"), data.get("sni")) if x)
        out.update(data.get("system") or ())
        out.update(data.get("doh") or ())
    out.update(x for x in report.get("bridge_names", ()) if x)
    return out


def redact_report(report, targets, extra=()):
    r = Redactor(targets, bridge_secrets(report) | set(extra))
    clean = r.value(copy.deepcopy({k: v for k, v in report.items() if k != "bridge_names"}))
    clean["redacted"] = True
    return clean
