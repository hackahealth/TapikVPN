# Standalone direct Smart DNS adapter (P0; not an active VPN mode)

The Bridge Smart DNS feature is distinct from authorized direct-client DNS.
A consumer-side subscription or source-IP approval is not inherited from a
Bridge subscription. Direct DNS and any eventual connection expose the
client's source IP to the provider/network, are not VPN encryption, and
must be presented as such.

This adapter is disabled by default and currently **not wired** to Windows,
Android, Linux, any CLI, or sing-box startup. No OS DNS settings, routes,
firewall, TUN, Kill Switch, proxy settings or certificates are changed. It
cannot open a destination socket or expose a DNS/HTTP/SOCKS server. It only
resolves an explicit named HTTPS/TCP destination in its configured allowlist,
using the existing bounded Smart DNS wire implementation, and returns public
candidate IP addresses plus the original TLS hostname. No system/default DNS
fallback. Other domains and IP literals are rejected by this adapter.

Example schema (placeholders must be replaced by operator-approved values):

    {
      "direct_smart_dns": {
        "enabled": true,
        "domains": ["<approved-domain>"],
        "servers": ["<approved-public-resolver-IP>"],
        "transport": "udp",
        "direct_provider_authorized": true,
        "source_ip_visible_acknowledged": true
      }
    }

Set to null or {"enabled":false} to disable. The two booleans are explicit
operator decisions, not evidence that a provider subscription is active.
Each resolution requires the caller to provide a live, authoritative
DirectAccessState confirming VPN inactive, no connect/disconnect transition,
Kill Switch and leak protection inactive, isolated direct egress approved
and authorization confirmed for this device's direct source IP. Unknown or
active protection state fails closed. State is checked before and after
resolution. No caller may interpret that candidate IP as authorization to
connect after protection state changes.

## Why activation is deferred

Windows _apply_route_policy currently combines sing-box FakeIP, DNS hijacking,
physical DNS, direct bypass, selected-service routing and Kill Switch/Anti-Leak
state. Device tunnel processes and other running protocol paths are managed
separately. Adding a direct Smart DNS rule to that shared configuration would
risk an unintended bypass or DNS leak. This package deliberately does not
inject a direct route or disable protection. It does not guarantee provider
reachability or that the OS egress is a particular public IP.

A later client integration must create a distinct, explicitly confirmed
"Direct Smart DNS — not a VPN" operation, derive state from the actual OS and
client protection managers (including crash/reconnect), verify the authorized
direct egress independently, serialize transition checks with dial operations,
show direct status without claiming VPN or anonymity, scope DNS and connections
without affecting unrelated applications, preserve end-to-end certificate
hostname validation, test failure/rollback and reject unauthorized destinations.
Do not auto-fallback from VPN or use public fallback resolvers. UDP/QUIC
destination transport is intentionally unsupported.

Focused tests: `python -m unittest discover -s tests -p test_direct_smartdns.py`.
No real provider, credentials, endpoint discovery or deployment was exercised.
