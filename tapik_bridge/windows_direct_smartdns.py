"""Windows direct Smart DNS profile preview and one-shot HTTPS test.

No GUI auto-connect, OS network changes, route changes, listener, proxy, or
provider discovery. Observable app/Windows state plus explicit operator
confirmation are required; unknown state is denied.
"""
from __future__ import annotations

import asyncio
import json
import os
import subprocess

from .direct_smartdns import DirectAccessState, DirectSmartDNS, DirectSmartDnsDenied
from .direct_https import DirectHTTPSConnector
from .smartdns import _domain

DIRECT_PROFILE = "Direct Smart DNS (HTTPS test only)"

_WINDOWS_STATE = r"""
$ErrorActionPreference = 'Stop'
$adapters = @(Get-NetAdapter -IncludeHidden)
$up = @($adapters | Where-Object { $_.Status -eq 'Up' })
$defaults = @(Get-NetRoute -ErrorAction Stop | Where-Object {
    $_.DestinationPrefix -eq '0.0.0.0/0' -or $_.DestinationPrefix -eq '::/0'
})
$physicalDefaults = @($defaults | Where-Object {
    $idx = $_.InterfaceIndex
    @($up | Where-Object { $_.InterfaceIndex -eq $idx -and $_.HardwareInterface -eq $true -and $_.Virtual -eq $false }).Count -eq 1
})
$virtualUp = @($up | Where-Object { $_.HardwareInterface -ne $true -or $_.Virtual -ne $false })
$profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
$block = @($profiles | Where-Object { [string]$_.DefaultOutboundAction -ne 'Allow' })
$ours = @(Get-NetFirewallRule -PolicyStore ActiveStore | Where-Object {
    $_.DisplayName -match '^MyVPN_(KS|AL)_' -and [string]$_.Enabled -eq 'True'
})
$vpn = @(Get-VpnConnection -ErrorAction Stop)
$vpn += @(Get-VpnConnection -AllUserConnection -ErrorAction Stop)
$vpnBusy = @($vpn | Where-Object { [string]$_.ConnectionStatus -ne 'Disconnected' })
$proxy = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
[pscustomobject]@{
   physical_defaults = ($defaults.Count -gt 0 -and $physicalDefaults.Count -eq $defaults.Count)
   no_virtual_up = ($virtualUp.Count -eq 0)
   firewall_known_allow = ($profiles.Count -gt 0 -and $block.Count -eq 0)
   no_tapik_protection = ($ours.Count -eq 0)
   no_vpn_busy = ($vpnBusy.Count -eq 0)
   no_user_proxy = (-not $proxy.ProxyEnable -and -not $proxy.AutoConfigURL -and -not $proxy.AutoDetect)
} | ConvertTo-Json -Compress
"""

_REQUIRED = {"physical_defaults", "no_virtual_up", "firewall_known_allow",
             "no_tapik_protection", "no_vpn_busy", "no_user_proxy"}


def profile_config(profile):
    """Accept only saved, explicitly selected direct profile settings."""
    if not isinstance(profile, dict) or profile.get("protocol") != DIRECT_PROFILE:
        raise DirectSmartDnsDenied("Select a Direct Smart DNS test profile")
    item = profile.get("direct_smart_dns")
    if not isinstance(item, dict):
        raise DirectSmartDnsDenied("Direct Smart DNS profile is not configured")
    adapter = DirectSmartDNS.from_config({"direct_smart_dns": item})
    if not adapter.enabled:
        raise DirectSmartDnsDenied("Direct Smart DNS profile is disabled")
    return adapter


def preview_domain(profile, hostname):
    adapter = profile_config(profile)
    try:
        host = _domain(hostname)
    except (ValueError, TypeError, UnicodeError):
        raise DirectSmartDnsDenied("Enter an approved DNS hostname, not a URL or IP address") from None
    if not adapter._resolver.matches(host):
        raise DirectSmartDnsDenied("This destination is outside the approved direct profile scope")
    return host


def profile_settings(domains, servers, transport, provider_authorized, source_ip_acknowledged):
    """Validate profile configuration without making any connection."""
    item = {"enabled": True, "domains": domains, "servers": servers, "transport": transport,
            "direct_provider_authorized": provider_authorized,
            "source_ip_visible_acknowledged": source_ip_acknowledged}
    DirectSmartDNS.from_config({"direct_smart_dns": item})
    return item


def provider_label(profile):
    """A provider name is operator-supplied display text only, never a discovered endpoint."""
    provider = profile.get("direct_smart_dns_provider", "")
    if not isinstance(provider, str):
        provider = ""
    provider = provider.strip()
    if any(ord(char) < 32 or ord(char) == 127 for char in provider):
        provider = ""
    if provider.casefold() in ("shecan", "shekan", "شکن"):
        return "شکن مستقیم (بدون بریج)"
    return "DNS هوشمند مستقیم (بدون بریج)" + (f" — {provider[:64]}" if provider else "")


def windows_network_clear(run=None):
    """Read-only conservative OS snapshot; no output or command failure means denied.

    This cannot enumerate every third-party WFP/VPN implementation or prove the
    external NAT source IP. Operator per-attempt confirmation is additional,
    and any observed foreign interface, route, VPN, proxy or protection denies.
    """
    if run is None:
        if os.name != "nt":
            return False
        run = lambda cmd: subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                                         timeout=5, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    try:
        result = run(["powershell", "-NoProfile", "-NonInteractive", "-Command", _WINDOWS_STATE])
        if result.returncode != 0 or result.stderr.strip():
            return False
        data = json.loads(result.stdout.strip())
        return isinstance(data, dict) and set(data) == _REQUIRED and all(data[k] is True for k in _REQUIRED)
    except Exception:
        return False


class WindowsDirectTest:
    """A single explicit HEAD / request; never a connected VPN/profile route."""

    def __init__(self, profile, *, app_idle, os_clear, confirmed_this_attempt=False):
        self._adapter = profile_config(profile)
        self._app_idle = app_idle
        self._os_clear = os_clear
        self._confirmed = confirmed_this_attempt is True

    def _state(self):
        if not self._confirmed:
            return DirectAccessState()
        try:
            if self._app_idle() is not True or self._os_clear() is not True or self._app_idle() is not True:
                return DirectAccessState()
        except Exception:
            return DirectAccessState()
        return DirectAccessState(vpn_active=False, vpn_connecting=False, vpn_disconnecting=False,
                                 kill_switch_active=False, leak_protection_active=False,
                                 direct_egress_confirmed=True, device_egress_entitlement_confirmed=True)

    async def test_once(self, hostname):
        # This isolated guard is used only while the GUI reserves an idle test
        # operation. Actual VPN transitions also refuse while reserved.
        self._state().assert_safe()
        connector = DirectHTTPSConnector(self._adapter, state=self._state, transition_guard=asyncio.Lock())
        return await connector.fetch(hostname, path="/", method="HEAD")
