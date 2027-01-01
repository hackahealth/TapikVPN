"""Fail-closed editor and wire contract for administrator-managed service routing.

This is descriptive configuration, not a routing/authorization engine. The Bridge
classifies the decoded destination and applies current server ACLs independently.
"""
from dataclasses import dataclass
import re

PROFILE_KEY = "bridge_service_routing"
MAX_GROUPS = 32
MAX_CHOICES = 128
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
BLOCK = "block"


def _id(value):
    if type(value) is not str or _ID.fullmatch(value) is None:
        raise ValueError("Invalid service routing identifier")
    return value


@dataclass(frozen=True)
class Group:
    id: str
    label: str
    routes: tuple


@dataclass(frozen=True)
class ServiceCatalog:
    groups: tuple
    default_routes: tuple
    udp_direct: bool=False


def _choices(values):
    if type(values) is not list or len(values) > MAX_CHOICES:
        raise ValueError("Invalid service routing choices")
    ids = [_id(value) for value in values]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate service routing choice")
    out = tuple(dict.fromkeys([BLOCK, *ids]))
    if len(out) > MAX_CHOICES:
        raise ValueError("Too many service routing choices")
    return out


def discovery(info):
    """Accept only the bounded version-1 discovery from an authenticated status."""
    if not isinstance(info, dict):
        return None
    value = info.get("service_routing")
    if (not isinstance(value, dict) or type(value.get("version")) is not int
            or value["version"] != 1 or value.get("enabled") is not True
            or type(value.get("groups")) is not list or len(value["groups"]) > MAX_GROUPS):
        return None
    try:
        groups = []
        ids = set()
        for item in value["groups"]:
            if not isinstance(item, dict):
                return None
            gid = _id(item.get("id"))
            if gid in ids:
                return None
            ids.add(gid)
            label = item.get("label")
            if not isinstance(label, str) or not label or len(label) > 120 or not label.isprintable():
                label = gid
            groups.append(Group(gid, label, _choices(item.get("routes"))))
        return ServiceCatalog(tuple(groups), _choices(value.get("default_routes")), udp_capable(info))
    except ValueError:
        return None


def normalize_policy(value, catalog=None):
    """Validate a full requested policy; omitted/unknown policy is never interpreted as default."""
    if (type(value) is not dict or set(value) != {"version", "groups", "default"}
            or type(value["version"]) is not int or value["version"] != 1
            or type(value["groups"]) is not dict or len(value["groups"]) > MAX_GROUPS):
        raise ValueError("Invalid explicit service routing policy")
    assigned = {_id(k): _id(v) for k, v in value["groups"].items()}
    default = _id(value["default"])
    if catalog is not None:
        expected = {g.id: g.routes for g in catalog.groups}
        if set(assigned) != set(expected) or any(route not in expected[group] for group, route in assigned.items()):
            raise ValueError("Service group selection not granted or incomplete")
        if default not in catalog.default_routes:
            raise ValueError("Default route not granted")
    return {"version": 1, "groups": dict(sorted(assigned.items())), "default": default}


def validate_ack(info, policy):
    ack = info.get("service_routing_ack") if isinstance(info, dict) else None
    if type(ack) is not dict or set(ack) != {"version", "accepted", "groups", "default"} or ack.get("accepted") is not True:
        raise ValueError("Bridge did not acknowledge service routing")
    echoed = normalize_policy({k: v for k, v in ack.items() if k != "accepted"})
    if echoed != normalize_policy(policy):
        raise ValueError("Bridge did not acknowledge the exact service routing policy")
    return echoed

def udp_capable(info):
    """Authenticated descriptive capability; does not claim external UDP health."""
    cap=info.get("service_routing_capabilities") if isinstance(info,dict) else None
    if not isinstance(cap,dict) or type(cap.get("version")) is not int or cap["version"]!=1:
        return False
    udp=cap.get("udp"); routes=cap.get("routes")
    direct=routes.get("direct") if isinstance(routes,dict) else None
    return (isinstance(udp,dict) and udp.get("mode")=="named-direct-only"
            and udp.get("enabled") is True and udp.get("requires_hostname") is True
            and isinstance(direct,dict) and direct.get("tcp") is True
            and direct.get("udp") is True and direct.get("quic") is True)


def validate_udp_ack(info, policy):
    if not udp_capable(info) or "direct" not in (*policy["groups"].values(),policy["default"]):
        raise ValueError("Named direct service UDP capability not granted")
    ack=info.get("service_udp_ack")
    if (type(ack) is not dict or set(ack)!={"version","accepted"}
            or type(ack["version"]) is not int or ack["version"]!=1 or ack["accepted"] is not True):
        raise ValueError("Bridge did not acknowledge named service UDP")
    return True
