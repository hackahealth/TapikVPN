"""Offline, reviewable Smart DNS setup. Never contacts a provider."""
import argparse
import copy
import json
import re

from .smartdns import SmartDNS
from .smartdns_config import normalized_policy

MAX_LIST_BYTES = 32768


def parse_list(text):
    """Accept plain suffixes/IPs separated by whitespace or comma, # comments."""
    if not isinstance(text, str) or len(text.encode("utf-8")) > MAX_LIST_BYTES:
        raise ValueError("list must be plain UTF-8 text (maximum 32 KiB)")
    values = []
    for line in text.splitlines():
        values.extend(x for x in re.split(r"[,\s]+", line.split("#", 1)[0].strip()) if x)
    return values


def read_list(path):
    with open(path, "rb") as handle:
        data = handle.read(MAX_LIST_BYTES + 1)
    if len(data) > MAX_LIST_BYTES:
        raise ValueError("list file exceeds 32 KiB")
    return data.decode("utf-8-sig")


def read_settings(config_path):
    from . import admin
    cfg = admin.load(config_path)
    return copy.deepcopy(cfg.get("smart_dns"))


def draft(domains_text, servers_text, *, provider, transport, mode, before):
    if provider not in ("generic", "shecan"):
        raise ValueError("select the actual authorized provider")
    if mode not in ("off", "on", "preserve"):
        raise ValueError("invalid default mode")
    if mode == "preserve":
        previous = SmartDNS.from_config({"smart_dns": before})
        mode = previous.default_mode if previous is not None else "off"
    return normalized_policy(parse_list(domains_text), parse_list(servers_text),
                             transport=transport, default_mode=mode,
                             provider=provider if provider == "shecan" else None)


def preview(policy):
    if policy is None:
        return "Disabled. Existing system/DoH resolution and upstream routes remain unchanged."
    resolver = SmartDNS.from_config({"smart_dns": policy})
    return ("Provider: " + ("Shecan (operator selected)" if resolver.provider else "Generic Smart DNS")
            + "\nStatus: configuration valid; provider connectivity NOT tested."
            + "\nDefault: " + ("Legacy inheritance" if resolver.default_mode is None else resolver.default_mode)
            + "\nTransport: " + resolver.transport.upper() + "/53 (unencrypted)"
            + "\nAuthorized resolver IPs: " + ", ".join(resolver.servers)
            + "\nDomain scope (" + str(len(resolver.domains)) + "):\n" + "\n".join(resolver.domains)
            + "\nDirect named TCP only. Scoped failures do not fall back; scoped UDP dropped."
            + "\nDestination TLS and unrelated system DNS settings remain unchanged.")


def apply(config_path, before, policy, *, approved=False):
    """Single-setting update of latest config, refusing stale edits.

    Existing settings outside smart_dns are not changed by this helper.
    A restart is never required by this helper and it has no network calls.
    """
    from . import admin
    SmartDNS.from_config({"smart_dns": policy})
    if policy is not None and approved is not True:
        raise ValueError("confirm provider authorization and selected DNS transport first")
    cfg = admin.load(config_path)
    if cfg.get("smart_dns") != before:
        raise ValueError("Smart DNS changed since review. Reopen settings before saving.")
    cfg["smart_dns"] = copy.deepcopy(policy)
    admin.save(config_path, cfg)
    return policy


def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline Smart DNS scope preview; optionally save an approved provider.")
    parser.add_argument("action", choices=("preview", "save"))
    parser.add_argument("--config", default="bridge_server.json")
    parser.add_argument("--provider", choices=("generic", "shecan"), required=True)
    parser.add_argument("--domain-file", required=True, help="local plain UTF-8 list of authorized suffixes")
    parser.add_argument("--resolvers", required=True, help="comma-separated authorized public resolver IPs")
    parser.add_argument("--transport", choices=("tcp", "udp"), default="tcp")
    parser.add_argument("--default", choices=("off", "on", "preserve"), default="preserve")
    parser.add_argument("--provider-approved", action="store_true")
    args = parser.parse_args(argv)
    try:
        before = read_settings(args.config)
        policy = draft(read_list(args.domain_file), args.resolvers, provider=args.provider,
                       transport=args.transport, mode=args.default, before=before)
        print(preview(policy))
        if args.action == "save":
            apply(args.config, before, policy, approved=args.provider_approved)
            print("Saved configuration only; provider connectivity not tested.")
    except (ValueError, OSError, SystemExit) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
