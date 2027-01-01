"""Offline Bridge first-run/setup model. No provider probes or host changes."""
from copy import deepcopy
import datetime
import math
import re
import time

from . import route_access
from .smartdns import SmartDNS
from .service_routing_setup import validated, reconcile_revocations
from .egress_registry import BoundEgressRegistry


def dashboard(config, live=None, *, now=None):
    """Configuration is never presented as successful provider connectivity."""
    live = live or {}
    now = time.time() if now is None else now
    heartbeat = live.get("time")
    running = type(heartbeat) in (int, float) and math.isfinite(heartbeat) and 0 <= now-heartbeat < 15
    users = config.get("users") or []
    result = {
        "tls": "configured" if config.get("tls", True) else "disabled",
        "heartbeat": "recent" if running else "not-confirmed",
        "registered": len(config.get("upstreams") or []),
        "named_candidates": max(0, len(route_access.eligible(config)) - 1),
        "accounts": len(users),
        "enabled_accounts": sum(u.get("enabled", True) is True for u in users),
        "named_grants": len((config.get("egress_policy") or {}).get("users") or {}),
        "service_groups": 0,
        "service_accounts": 0,
        "smart_dns": "disabled",
        "provider_health": "not-tested",
    }
    try:
        resolver = SmartDNS.from_config(config)
        if resolver is not None:
            result["smart_dns"] = "shecan" if resolver.provider else "generic"
    except ValueError:
        result["smart_dns"] = "invalid"
    try:
        spec = config.get("service_routing") or {}
        if spec.get("enabled") is True:
            validated(config)
            result["service_groups"] = len(spec["groups"])
            result["service_accounts"] = len(spec["users"])
    except (ValueError, KeyError):
        result["service_groups"] = result["service_accounts"] = None
    return result


def first_user(config, name, password, quota, days, devices):
    """Build a draft account; never writes config or starts a server."""
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}",name):
        raise ValueError("Use 1-64 ASCII letters/digits, dots, dashes or underscores for the new account name.")
    if not isinstance(password, str) or len(password) < 12 or len(password.encode("utf8"))>128 or any(c.isspace() for c in password):
        raise ValueError("Use a strong password, 12-128 UTF-8 bytes without whitespace.")
    if type(quota) not in (int,float) or not math.isfinite(quota) or not 0<=quota<=1000000:
        raise ValueError("Quota must be a non-negative GB value (0 = unlimited).")
    if type(days) is not int or not 0<=days<=3650:
        raise ValueError("Days must be 0-3650 (0 = no expiry).")
    if type(devices) is not int or not 0<=devices<=1000:
        raise ValueError("Device limit must be 0-1000 (0 = unlimited).")
    candidate=deepcopy(config)
    accounts=candidate.setdefault("users",[])
    if any(u.get("name")==name for u in accounts):
        raise ValueError("Account already exists. Choose another name or edit it in Users.")
    entry={"name":name,"password":password,"enabled":True,"quota_gb":quota,
           "max_devices":devices,"smart_dns_client_choice":False}
    if days:
        entry["expires"]=(datetime.date.today()+datetime.timedelta(days=days)).isoformat()
    accounts.append(entry)
    # New accounts start with existing Bridge default, not newly approved routes.
    BoundEgressRegistry.from_bridge_config(candidate)
    validated(candidate)
    return candidate


def preview_account(candidate, name):
    user=next(u for u in candidate["users"] if u["name"]==name)
    return ("Account: "+name+"\nEnabled; Bridge default only. No named route or Smart DNS permission is added.\n"
            +"Quota: "+(f"{user['quota_gb']:g} GB (upload + download)" if user["quota_gb"] else "Unlimited")+"\n"
            +"Expiry: "+(user.get("expires") or "No expiry")+"\n"
            +"Concurrent devices: "+(str(user["max_devices"]) if user["max_devices"] else "Unlimited")+"\n"
            +"Credentials are not included in this review. Server and provider health remain untested.")


def save_reviewed(path, before, target):
    """Reject a stale draft, validate before saving, return actual persisted snapshot."""
    from . import admin
    current=admin.load(path)
    if current != before:
        raise ValueError("Configuration changed after review. Reopen the form; no changes were saved.")
    candidate=deepcopy(target)
    BoundEgressRegistry.from_bridge_config(candidate)
    reconcile_revocations(candidate)
    validated(candidate)
    # The existing config writer performs atomic replacement; retain all unrelated keys.
    admin.save(path,candidate)
    return admin.load(path)
