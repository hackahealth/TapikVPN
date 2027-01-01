"""Offline eligibility gates for the user's selected Windows Emergency profile."""
from __future__ import annotations


def refusal_reason(profile, settings, *, locked, admin, runtime_ready):
    """Empty string means eligible to ask for per-attempt consent, not connected.

    No automatic discovery, profile substitution or network traffic is involved.
    """
    if type(profile) is not dict or not isinstance(profile.get("name"), str) or not profile["name"].strip():
        return "Select an existing saved Tor TUN or WireGuard profile."
    protocol = profile.get("protocol")
    if protocol == "Tor Network":
        if profile.get("use_tun") is not True:
            return "Emergency Connect requires a saved Tor profile in TUN mode."
    elif protocol == "WireGuard":
        if not isinstance(profile.get("wg_conf"), str) or not profile["wg_conf"].strip():
            return "Select a saved WireGuard profile with its own configuration."
    else:
        return "Only saved Tor TUN and WireGuard profiles are supported in this phase."
    if locked:
        return "An active or unrecovered network protection lock exists. Emergency Connect will not unlock it."
    if (settings.get("kill_switch") is not True or settings.get("anti_leak", True) is not True
            or settings.get("route_mode", "full") != "full" or settings.get("split_mode", "Off") != "Off"
            or settings.get("bypass_updates", True) is not False
            or settings.get("iran_direct", False) is not False
            or settings.get("experimental_tor_fakeip", False) is not False):
        return ("Use full-system mode, enable Strict Kill Switch and Anti-Leak, "
                "and disable split tunneling, update/domestic bypass and experimental Tor FakeIP first.")
    if not admin:
        return "TUN requires Administrator privileges."
    if not runtime_ready:
        return "Required Tor or sing-box runtime is missing; Emergency Connect will not download it."
    return ""
