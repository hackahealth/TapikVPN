"""Administrator-only service policy editor; no network operations."""
from copy import deepcopy
from .egress_registry import BoundEgressRegistry
from .smartdns import SmartDNS
from .smartdns_setup import parse_list, MAX_LIST_BYTES


def validated(config):
    from .service_routing import ServiceRouting
    return ServiceRouting.from_config(config, BoundEgressRegistry.from_bridge_config(config))


def groups_from_text(text):
    if len(text.encode("utf-8")) > MAX_LIST_BYTES:
        raise ValueError("group list exceeds 32 KiB")
    groups = []
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        parts = [part.strip() for part in line.split("|")]
        if len(parts) != 3 or not all(parts):
            raise ValueError("each group needs: id | label | authorized domain suffixes")
        groups.append({"id": parts[0], "label": parts[1], "domains": parse_list(parts[2])})
    return groups


def route_choices(config, username, group=None):
    registry = BoundEgressRegistry.from_bridge_config(config)
    grants = registry.policy.grants if registry is not None else {}
    grant = grants.get(username)
    choices = set(grant.allowed if grant else ()) | {"block"}
    account = next((u for u in config.get("users", []) if u.get("name") == username), {})
    resolver = SmartDNS.from_config(config)
    if group and resolver and "direct" in choices and account.get("smart_dns_client_choice") is True:
        if all(resolver.matches(host) for host in group["domains"]):
            choices.add("smartdns")
    return sorted(choices)


def configure_groups(config, groups, enabled=True, *, udp_direct=None):
    cfg = deepcopy(config)
    if not enabled:
        cfg["service_routing"] = {"enabled": False}
    else:
        current = cfg.get("service_routing") or {}
        cfg["service_routing"] = {"enabled": True, "groups": deepcopy(groups),
                                  "users": deepcopy(current.get("users", {}))}
        if udp_direct is not None or "udp_direct" in current:
            cfg["service_routing"]["udp_direct"] = current.get("udp_direct", False) if udp_direct is None else udp_direct
    validated(cfg)
    return cfg


def configure_account(config, username, group_routes, default_routes):
    cfg = deepcopy(config)
    policy = cfg.get("service_routing") or {}
    if not policy.get("enabled"):
        raise ValueError("Enable and configure service groups before granting access")
    users = policy["users"]
    if group_routes is None:
        users.pop(username, None)
    else:
        users[username] = {"groups": deepcopy(group_routes), "default_routes": list(default_routes)}
    validated(cfg)
    return cfg


def save(path, previous, target):
    from . import admin
    cfg = admin.load(path)
    if cfg.get("service_routing") != previous:
        raise ValueError("Service policy changed since review; reopen the dialog")
    cfg["service_routing"] = deepcopy(target)
    validated(cfg)
    admin.save(path, cfg)


def reconcile_revocations(cfg):
    """Discard whole affected account policies instead of widening permissions."""
    policy = cfg.get("service_routing")
    if not isinstance(policy, dict) or policy.get("enabled") is not True:
        return
    registry = BoundEgressRegistry.from_bridge_config(cfg)
    if registry is None:
        cfg["service_routing"] = {"enabled": False}
        return
    users = policy.get("users", {})
    groups = {g["id"]: g for g in policy.get("groups", [])}
    accounts = {u["name"]: u for u in cfg.get("users", []) if u.get("enabled", True) is True}
    for name, grant in list(users.items()):
        if name not in accounts or name not in registry.policy.grants:
            users.pop(name)
            continue
        defaults = set(route_choices(cfg, name))
        if not set(grant["default_routes"]) <= defaults or any(
                not set(routes) <= set(route_choices(cfg, name, groups[group_id]))
                for group_id, routes in grant["groups"].items() if group_id in groups):
            users.pop(name)
    validated(cfg)

def main(argv=None):
    import argparse
    import json
    from . import admin
    from .smartdns_setup import read_list
    parser = argparse.ArgumentParser(description="Preview or set administrator-owned service routing permissions.")
    parser.add_argument("--config", default="bridge_server.json")
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("show", help="show service policy only")
    for action in ("groups-preview", "groups-set"):
        p = sub.add_parser(action)
        p.add_argument("--file", required=True, help="local UTF-8 id | label | domain list file")
        if action.endswith("set"):
            p.add_argument("--confirm", action="store_true", required=True)
    for action in ("account-preview", "account-set"):
        p = sub.add_parser(action)
        p.add_argument("username")
        p.add_argument("--file", required=True, help="local JSON with groups and default_routes only")
        if action.endswith("set"):
            p.add_argument("--confirm", action="store_true", required=True)
    args = parser.parse_args(argv)
    try:
        cfg = admin.load(args.config)
        before = cfg.get("service_routing")
        if args.action == "show":
            validated(cfg)
            print(json.dumps(before, ensure_ascii=False, indent=2))
            return
        if args.action.startswith("groups"):
            candidate = configure_groups(cfg, groups_from_text(read_list(args.file)))
        else:
            spec = json.loads(read_list(args.file))
            if not isinstance(spec, dict) or set(spec) != {"groups", "default_routes"}:
                raise ValueError("account file requires groups and default_routes")
            candidate = configure_account(cfg, args.username, spec["groups"], spec["default_routes"])
        target = candidate["service_routing"]
        print(json.dumps(target, ensure_ascii=False, indent=2))
        print("Validated configuration; connection health NOT tested.")
        if args.action.endswith("set"):
            save(args.config, before, target)
            print("Saved.")
    except (ValueError, OSError, SystemExit) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
