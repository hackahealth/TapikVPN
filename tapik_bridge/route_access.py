"""Local operator permissions. A catalog is descriptive, never a bearer grant."""
from copy import deepcopy

from .egress_policy import DIRECT, EgressDenied, _name
from .egress_registry import BoundEgressRegistry, _local_endpoint


def eligible(config):
    """Advertise names, never connection details, credentials, or provider addresses."""
    items = {DIRECT: "direct"}
    for entry in config.get("upstreams", []):
        try:
            name = _name(entry.get("name"))
            ep = _local_endpoint(entry)
            if name != DIRECT:
                items[name] = ep.provider or ep.kind
        except (AttributeError, EgressDenied):
            continue
    return items


def classic_enabled(config):
    services = config.get("vpn_servers") or {}
    return any(bool((services.get(key) or {}).get("enabled"))
               for key in ("openvpn", "sstp", "l2tp", "pptp"))


def validate_strict(config):
    strict = False
    for user in config.get("users", []):
        if type(user.get("require_named_egress", False)) is not bool:
            raise EgressDenied("require_named_egress must be true or false")
        strict |= user.get("require_named_egress", False)
    if strict and classic_enabled(config):
        raise EgressDenied("Stop classic VPN servers first: their kernel tunnels cannot enforce named routes")


def set_access(config, name, routes, *, allow_default, allow_dns):
    """Prepare on a copy. Only an explicit form or CLI submission grants access."""
    cfg = deepcopy(config)
    user = next((u for u in cfg.get("users", []) if u.get("name") == name), None)
    if user is None or user.get("enabled", True) is not True:
        raise ValueError("Choose an enabled account")
    choices = eligible(cfg)
    if len(routes) > 128 or len(set(routes)) != len(routes) or any(r not in choices for r in routes):
        raise ValueError("Select distinct supported Bridge routes (maximum 128)")
    if allow_dns and not allow_default:
        raise ValueError("Smart DNS selection requires the Bridge default path; it is not a tunnel")
    old = cfg.get("egress_policy", {})
    if routes or old.get("enabled") is True:
        pol = old if old.get("enabled") is True else dict(enabled=True, approved_routes=[], users={})
        cfg["egress_policy"] = pol
        approved = pol["approved_routes"]
        for route in routes:
            if route not in approved:
                approved.append(route)
        grants = pol["users"]
        prev = grants.get(name, {}).get("default")
        if routes:
            grants[name] = dict(allowed=list(routes), default=prev if prev in routes else routes[0])
        else:
            grants.pop(name, None)
    user["require_named_egress"] = not allow_default
    user["smart_dns_client_choice"] = allow_dns
    validate_strict(cfg)
    BoundEgressRegistry.from_bridge_config(cfg)
    return cfg


def catalog(server, user):
    registry = server.egress_registry
    grant = registry.policy.grants.get(user.name) if registry is not None else None
    strict = user.require_named_egress
    out = {"version": 1, "routes": [], "bridge_default_allowed": not strict,
           "smart_dns_choice": bool(not strict and user.smart_dns_client_choice and server.smart_dns)}
    if grant is None:
        return out
    ready = server._egress_router_ready()
    available = registry.available(server.router) if ready else ()
    for name in sorted(grant.allowed):
        ep = registry.endpoints.get(name)
        bound = ready and (name == DIRECT or name in available)
        item = {"id": name, "kind": ep.kind if ep else DIRECT,
                "transport": "tcp-ip-tor-domain" if registry.domain_capable(name) else "tcp-ip-only",
                "available": bool(bound), "health": "unknown" if bound else "unavailable"}
        if ep and ep.provider:
            item["provider"] = ep.provider
        out["routes"].append(item)
    return out


def register(config, name, kind, port, isolated=False):
    """Registration is separate from granting access; it never starts a process."""
    cfg = deepcopy(config)
    if _name(name) == DIRECT or any(e.get("name") == name for e in cfg.get("upstreams", [])):
        raise ValueError("Use a new non-reserved route ID")
    if kind == "openvpn-sidecar":
        from .openvpn_egress import build_openvpn_egress
        entry = build_openvpn_egress(name, port, isolated=isolated)
    elif kind in ("tor", "socks5"):
        entry = {"name": name, "type": kind, "server": "127.0.0.1", "port": port}
        entry["start" if kind == "tor" else "udp"] = False
    else:
        raise ValueError("Unsupported local service")
    _local_endpoint(entry)
    cfg.setdefault("upstreams", []).append(entry)
    return cfg


def save_access(path, name, routes, **options):
    from . import admin
    admin.save(path, set_access(admin.load(path), name, routes, **options))


def save_registration(path, name, kind, port, isolated=False):
    from . import admin
    admin.save(path, register(admin.load(path), name, kind, port, isolated))
