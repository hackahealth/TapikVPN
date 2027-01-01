# Using an existing OpenVPN exit on the Bridge

**Inbound** OpenVPN (clients dialing the Bridge) and **outbound** OpenVPN
(the Bridge using a provider as its exit) are separate. The existing
`vpnserver openvpn` and `ovpn` commands handle inbound connections only.
This adapter supports *an existing, separately managed outbound tunnel*. It
does not import a provider's .ovpn profile, install OpenVPN, or start it.

1. As the Bridge operator, provision an isolated OpenVPN client outside the
   Bridge process. Its SOCKS5 TCP listener must be reachable by the Bridge on
   IPv4 loopback only; do not give untrusted local users access to either
   environment. The sidecar must enforce that **both upstream connections and
   DNS fail closed when the VPN goes down**, and reject private destinations
   according to your policy. Merely pointing a SOCKS proxy at localhost does
   *not* guarantee any of these properties. If isolation cannot be guaranteed,
   do not enable or grant this exit.
2. Generate the non-secret entry for that listener (example port only):
   `python -m tapik_bridge.openvpn_egress --name ovpn-office --port 15432 --confirm-isolated`.
   Review and append the printed object to the existing `upstreams` array,
   using a unique name; keep `upstream_fallback` set to `block`. Do not replace
   the rest of the configuration. This command does not edit files or grant users
   access. Never paste the provider profile, private keys or passwords into a route
   name, shared catalog or issue.
3. Grant/select this exit only for intended users in a Bridge version enforcing
   per-user route permissions. In legacy builds route rules can override the
   user's default: assigning a default exit is not an access restriction.
4. Before publishing this exit, verify provider egress and DNS with an authorized
   destination, then interrupt the tunnel in a test environment and confirm both
   fail rather than using the host connection. Confirm ordinary host connections
   are unaffected. The Bridge TCP exchange and a connected SOCKS endpoint alone
   do not attest to OpenVPN health.

TCP only. There is no UDP relay in this adapter. DNS behavior for a client
sending an already-resolved IP still depends on the client's separate resolver.
A sidecar label describes operator configuration, not a verified provider.
