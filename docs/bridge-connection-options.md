# Bridge connection options (development preview)

**Manager:** Users → select an enabled account → Access → **Connection options…**. Register existing loopback Tor/SOCKS services here, or an already isolated OpenVPN-to-SOCKS sidecar. Registration alone grants nobody access. Give the route an operator-chosen **public identifier** (do not put passwords, domains, IPs or account details in it). Check the routes this account may select, then **Save account permissions**. The running Bridge reloads config; reconnect the client to refresh its catalog.

* For strict allow-list enforcement, **uncheck “Also allow the Bridge default and legacy clients”**. Unlisted or removed routes cannot be selected. No selected route, unavailable binding, forbidden operation, and connection failure do not fall back to the default. Native clients can still discover choices with an authenticated TLS PING before selecting. Legacy modes that cannot negotiate a route cannot carry traffic for this account. Classic kernel-routed VPN servers cannot enforce this guarantee: stop them first, separately. No production firewall or host routing is changed here.
* With **Bridge default** enabled, existing clients keep their normal path, with the operator's existing routing rules. This is a separate permission: those rules may legitimately use an upstream that is not offered as a named selection. Disabling Smart DNS *selection* does not override an existing globally inherited resolver.
* **Configure Smart DNS…** sets allowed suffixes and the provider-authorized public resolver IPs. Mark your authorized resolver as **Shecan (شکن)** explicitly and enable Smart DNS selection for each eligible account. A different resolver is never called Shecan. The TLS response sends the permitted label, not provider credentials or addresses. This is scoped DNS, not a VPN exit. For an opt-in setup keep Bridge default DNS off and allow client selection. Provider authorization, real-world domain coverage and local network reachability remain operator checks.
* **OpenVPN:** This preview connects through an already-running, operator-isolated loopback SOCKS sidecar on TCP. It does **not** import/play a raw `.ovpn` file, start OpenVPN or verify a public exit. See [requirements and limitations](openvpn-egress-sidecar.md). A registered service is not proof that its tunnel or internet uplink is healthy.
* **Tor:** Bind a pre-existing authorized loopback SOCKS5 listener. For named routes the response declares the exact scope: numeric TCP only unless the existing server Tor-domain policy separately grants scoped domain support. No named UDP support is advertised.

Headless equivalent (use the Bridge configuration path and account names for your installation):

```sh
python -m tapik_bridge.admin --config bridge_server.json routes register local-tor tor 9050
python -m tapik_bridge.admin --config bridge_server.json routes register office-ovpn openvpn-sidecar 1099 --isolated
python -m tapik_bridge.admin --config bridge_server.json routes grant alice --allow local-tor --allow office-ovpn --bridge-default off --smart-dns-choice off
```

Valid, authenticated TLS PING/MUX returns only **this account's** choices in `route_catalog` version 1. `available` means the current router recognizes the binding; `health: unknown` is **not** a successful end-to-end test. Select with the existing authenticated MUX `egress_route`; do not relay or open the default tunnel for discovery. Status includes `used_bytes`, `quota_bytes`, `remaining_bytes`, `expires` and `days_remaining` (ceil of remaining 24h periods). Null means unlimited/no expiry, not zero; an absent field on an older Bridge means unavailable. A catalog is never an authorization token. The data path rechecks permission and availability.

Plaintext inner-link compatibility supplies limited protocol capabilities only; when explicitly configured an already authenticated client may see its own login name, never provisioning credentials, quota, or route catalog. Denied accounts/devices receive no account information. Named-only accounts never receive alternate transport credentials.
