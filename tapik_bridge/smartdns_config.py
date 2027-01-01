"""Shared administrator configuration helpers (no network access)."""
from .smartdns import SmartDNS


def normalized_policy(domains, servers, transport="tcp"):
    """Validate with the exact runtime policy parser before saving."""
    resolver = SmartDNS.from_config({"smart_dns": {"domains": domains, "servers": servers, "transport": transport}})
    return {"domains": list(resolver.domains), "servers": list(resolver.servers), "transport": resolver.transport}


def current_policy(config_path):
    from . import admin
    resolver = SmartDNS.from_config(admin.load(config_path))
    if resolver is None:
        return None
    return {"domains": list(resolver.domains), "servers": list(resolver.servers), "transport": resolver.transport}


def save_policy(config_path, domains=None, servers=None, *, approved=False, transport="tcp"):
    """Replace only smart_dns, reloading the latest config at the point of save."""
    from . import admin
    if domains is None and servers is None:
        policy = None
    else:
        if not approved:
            raise ValueError("Confirm an authorized provider that supports the selected DNS transport first")
        policy = normalized_policy(domains, servers, transport)
    config = admin.load(config_path)
    config["smart_dns"] = policy
    admin.save(config_path, config)
    return policy


def describe(policy):
    if policy is None:
        return "Smart DNS: disabled (default system/DoH resolver preserved)."
    return ("Smart DNS: enabled for direct named TCP routes only.\n"
            + "Domains: " + ", ".join(policy["domains"]) + "\n"
            + "Authorized " + policy["transport"].upper() + "/53 resolvers: " + ", ".join(policy["servers"]) + "\n"
            + "Scoped failures do not fall back; direct scoped UDP is dropped. "
              "DNS transport is unencrypted; destination TLS is unchanged.")
