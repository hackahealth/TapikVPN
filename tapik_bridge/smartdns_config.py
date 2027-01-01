"""Shared administrator configuration helpers (no network access)."""
from .smartdns import SmartDNS


def normalized_policy(domains, servers, transport="tcp", default_mode=None, provider=None):
    """Validate with the exact runtime policy parser before saving."""
    config = {"domains": domains, "servers": servers, "transport": transport}
    if provider is not None:
        config["provider"] = provider
    if default_mode is not None:
        config["default_mode"] = default_mode
    resolver = SmartDNS.from_config({"smart_dns": config})
    return _normalized(resolver)


def _normalized(resolver):
    if resolver is None:
        return None
    policy = {"domains": list(resolver.domains), "servers": list(resolver.servers), "transport": resolver.transport}
    if resolver.provider:
        policy["provider"] = resolver.provider
    if resolver.default_mode is not None:
        policy["default_mode"] = resolver.default_mode
    return policy


def current_policy(config_path):
    from . import admin
    return _normalized(SmartDNS.from_config(admin.load(config_path)))


def save_policy(config_path, domains=None, servers=None, *, approved=False, transport="tcp", default_mode=None, provider=None):
    """Replace only smart_dns, reloading the latest config at the point of save.

    New configurations default to ordinary DNS (off). Existing valid policies
    preserve their explicit or legacy default unless an operator selects one.
    """
    from . import admin
    config = admin.load(config_path)
    if domains is None and servers is None:
        policy = None
    else:
        if not approved:
            raise ValueError("Confirm an authorized provider that supports the selected DNS transport first")
        if default_mode is None:
            try:
                previous = SmartDNS.from_config(config)
            except ValueError:
                previous = None  # Repair is explicit; use the safe new-policy default.
            default_mode = previous.default_mode if previous is not None else "off"
        policy = normalized_policy(domains, servers, transport, default_mode, provider)
    config["smart_dns"] = policy
    admin.save(config_path, config)
    return policy


def save_default(config_path, mode):
    """Change only default selection without disabling provider availability."""
    from . import admin
    if type(mode) is not str or mode not in ("on", "off"):
        raise ValueError("Smart DNS default must be on or off")
    config = admin.load(config_path)
    resolver = SmartDNS.from_config(config)
    if resolver is None:
        raise ValueError("Configure an approved Smart DNS provider first")
    config["smart_dns"] = dict(config["smart_dns"], default_mode=mode)
    SmartDNS.from_config(config)
    admin.save(config_path, config)
    return config["smart_dns"]


def describe(policy):
    if policy is None:
        return "Smart DNS: disabled (default system/DoH resolver preserved)."
    mode = policy.get("default_mode")
    default = ("legacy Smart DNS inheritance (unchanged)" if mode is None else
               ("Smart DNS (on)" if mode == "on" else "normal system/DoH (off; opt-in only)"))
    return ("Smart DNS: available for direct named TCP routes only.\n"
            + "Bridge default: " + default + "\n"
            + "Domains: " + ", ".join(policy["domains"]) + "\n"
            + "Authorized " + policy["transport"].upper() + "/53 resolvers: " + ", ".join(policy["servers"]) + "\n"
            + "Scoped Smart DNS failures do not fall back; selected direct scoped UDP is dropped. "
              "DNS transport is unencrypted; destination TLS is unchanged.")
