# Named egress policy — authenticated numeric TCP lab mode

The Bridge already has server-owned upstreams (direct, SOCKS5, HTTP, Tor and
sing-box/link runtime), destination rules and per-account defaults. It also has
a legacy optional direct fallback. Adding a client-selected egress without a
separate authorization and fail-closed path would let clients override
administrator intent or unexpectedly exit directly.

`tapik_bridge.egress_policy.EgressPolicy` is the opt-in, isolated authorization
adapter used by the negotiated numeric-TCP mode described below. The module receives
only registered names, never addresses, links, passwords, or third-party catalog
data. No probing, automatic endpoint discovery, setup, or credential handling.
For example, the operator can approve existing local runtime profiles:

```json
{"users":{"alice":{"allowed":["office","local-tor"],"default":"office"},
          "bob":{"allowed":["direct"],"default":"direct"}}}
```

The names are logical identifiers only; actual approved endpoint configuration is
managed by the operator and existing runtime. No imported provider is trusted
implicitly. Before considering any provider, verify its terms, privacy,
reliability, ownership and credential protection; never send traffic via unknown
proxies. Use only local authenticated runtime sockets or securely authenticated
authorized upstream connections. A free service is not automatically approved.

Original adapter contract (session integration and remaining limitations below):
1. Parse and validate policy against operator-registered upstream names before
   enabling it, and fail closed on invalid config. Keep the old mode unchanged
   for installations not opting in. The policy must be immutable per snapshot.
2. Authenticate the user first, retain quotas, device/session permissions, and
   validate destination against existing private-address/allow policies. Treat
   SNI as a hint, not authorization. Pass the server's matched rule upstream or
   block status (not the default) as `forced_route`. If a client explicitly
   requests a different route from a matched rule, deny. An unregistered user,
   unknown/unavailable route, removed grant or unapproved direct is denied.
3. Only an authenticated, versioned, separately validated protocol field should
   carry a client-selected name. In the negotiated mode below, absence stays
   legacy; a granted route is not mandatory for other connections. Never accept
   endpoint/credential overrides. Expose only
   user-authorized names, without provider details or secrets. Recheck the live
   registry and authorization when a connection opens; also revoke long-lived
   sessions on permission changes. The native TLS/MUX hello is now extended;
   desktop GUI and other transports remain outside this feature.
4. Bind destination validation, DNS handling and accounting to existing server
   connectors. `open_tcp` dispatches exactly one selected route and never retries
   direct on named-route failure. Catch `EgressDenied` as forbidden; upstream
   failures are connection failures, never direct. No use of legacy
   upstream_fallback for an explicit session. Only native TLS/MUX supports this
   mode; UDP, ordinary DNS/GRE and domain targets are denied in it. Extending it
   to alternate ingress/transport paths requires new tests. Do not enable it in
   production on the strength of these fixtures alone.
5. Verify credentials, TLS and endpoint authorization separately; no automatic
   unknown endpoints, no unapproved traffic, no changes to live systems. Existing
   plain external SOCKS credentials are not automatically safe. Add isolated
   integration and real platform tests before release. Audit decisions without
   leaking endpoint secrets.

Test the isolated policy with `python -m unittest discover -s tests -p
'test_egress_policy.py' -v`. Tests include actual localhost loopback TCP and
failure/denial fixtures, no third-party service or deployment. These tests alone
are not evidence of full Bridge integration or traffic-path protection.


## Bounded operator config and local SOCKS adapter

The second lab module, `tapik_bridge.egress_registry.BoundEgressRegistry`,
parses the actual Bridge config separately from the existing router. Missing
`egress_policy` or exactly `{"enabled":false}` leaves the legacy behavior
untouched; invalid enable flags and malformed enabled config raise
`EgressDenied` rather than silently switching the mode off. Example fragment
to be merged with existing operator-owned user configuration, not a working
standalone server configuration:

```json
{
  "upstream_fallback": "block",
  "upstreams": [
    {"name":"local-tor","type":"tor","start":false,"server":"127.0.0.1","port":9050}
  ],
  "egress_policy": {
    "enabled": true,
    "approved_routes": ["local-tor","direct"],
    "users": {
      "alice": {"allowed":["local-tor"],"default":"local-tor"},
      "bob": {"allowed":["direct"],"default":"direct"}
    }
  }
}
```

Both accounts must already exist and be enabled in the server's `users`.
The config must explicitly approve every grant including direct. Only
already-running loopback Tor (`start:false`) and existing local SOCKS5
(`udp:false`) with numeric `127.0.0.1` or `::1`, explicit port and no
credentials are accepted; managed helper startup, external providers, links,
automatic proxy discovery and any fallback are deliberately unsupported.
An exact runtime name/kind/IP/port match, no process or credentials, TCP-only,
and ready state are checked against the existing `UpstreamRouter.get()`
on every connect. A mismatch fails closed. The local host operator must also
control and protect its loopback service; matching the host/port does not
authenticate an arbitrary process running there.

Integration seam: `BoundEgressRegistry.from_bridge_config(config)` returns
an immutable grant/endpoint snapshot or None when disabled. Configure the
existing router, then pass it to `connect(router, authenticated_user,
validated_ip=..., port=..., requested=..., forced_route=...,
transport="tcp", open_direct=...)`. The validated numeric IP must be the
destination approved by the server's own network policy, with the direct
callback fixed to the same approved address and port. The local adapter
uses version-checked, no-auth SOCKS5 CONNECT, no DNS lookup and no fallback.
It refuses UDP/GRE/DNS and malformed or nonnumeric destinations. It does
not perform destination authorization, DNS resolution or remote DNS itself;
do not resolve on a direct path and assume privacy. The Bridge now invokes this parser for the opt-in native TLS/MUX mode below.
General domain/DNS and other ingress modes are not integrated. Do not equate
this with comprehensive web access, privacy or a full-device VPN.

The isolated tests use the actual `UpstreamRouter.configure/get` with
already-running local mock endpoints, a SOCKS5 proxy fixture that forwards
only to a synthetic TCP loopback target, malformed SOCKS replies, route
configuration, account/endpoint drift and unsupported transports. Run
`python -m unittest discover -s tests -p 'test_egress*.py' -v`.
No real Tor network, external DNS, provider, credentials or deployment is
used by the isolated adapter tests. The additional native-session fixtures below
exercise the actual local Bridge client/server and mock SOCKS endpoint only.


## Native Tapik TLS/MUX negotiation (lab candidate)

The standalone Python client (Windows/Linux where the existing CLI is available)
accepts optional `--egress-route NAME`. This is an explicit per-session mode
for operator-approved route names, **not a general Tor/browser VPN**.
Use a named route only after operator approval and verification of the local
SOCKS service. No new GUI option, Android support, link-based client mode,
automatic provider discovery, DNS remote-resolution policy, whole-system
TUN compatibility or alternate ingress integration is claimed.

- No option means legacy Tapik/SmartDNS behavior, even for accounts that also
  have a grant. Grants authorize a selection; they do not impose an account-wide
  egress mandate. Existing server route rules remain the source of mandatory
  ordinary routing policy. This feature does not alter that policy for other
  sessions.
- The native authenticated TLS WebSocket PING and MUX hello may contain
  `egress_route` as one approved logical name. The server returns an explicit
  `egress` acknowledgement containing version 1, accepted true, the exact route,
  and capability `tcp-ip-only`; errors retain non-OK status. The client requires
  the exact acknowledgement on both checks, rejects older servers ignoring it,
  refuses legacy per-stream fallback, and does not start a selected local SOCKS
  listener until a negotiated MUX session exists. The selected route is
  immutable for that client instance. Real TLS to the Bridge endpoint is
  required, including on server side; TLS termination elsewhere with plaintext
  inbound WebSocket does not qualify. Verify the server certificate or trusted
  pin as usual. Local SOCKS listener must remain loopback-only.
- Authentication, account/quota/device/connection checks and relay byte/rate
  accounting are reused. At each selected stream, the exact current policy
  and ready configured router are checked. A valid matched numeric route rule
  can restrict/deny the client choice. When a domain/SNI rule could apply to an
  IP-only request, the request fails rather than guessing a name or sending
  a premature success response. Private addresses remain denied unless the
  operator explicitly enables the existing `allow_private` setting.
- Numeric TCP only: ordinary DNS requests (ports 53/853), domain targets,
  UDP and GRE are rejected. There is no remote DNS, SNI-based target override,
  direct resolver or silent fallback. DNS encapsulated by an application
  inside arbitrary TCP/HTTPS is not detectable as DNS here. Do not use this
  mode as evidence of DNS-leak protection for a browser/system. An explicit
  SmartDNS on/off choice conflicts with named egress; they are separate modes.
  Inherited SmartDNS default is not used for explicit numeric-only egress.
- Valid config reload revokes existing selected sessions and forces a new
  acknowledged handshake; stale/partial router state cannot route a selected
  stream. The selected logical route is included in the connection history
  when history is enabled; no credentials or external provider secrets.
- Matching the approved local service endpoint remains the operator's
  responsibility; no new service startup or external provider logic is added.

Additional fixture:
`python -m unittest discover -s tests -p 'test_egress_sessions.py' -v`.
It uses actual local TLS, native authenticated WebSocket/MUX, local SOCKS
entrypoint, existing Bridge route checks, approved synthetic loopback proxies,
and synthetic echo targets. It tests legacy/direct and cross-session isolation,
wrong credentials, account quota, unapproved routes, raw UDP/domain/GRE/DNS
rejections, route blocks and conflicts, reload revocation, SmartDNS isolation,
old-server missing acknowledgement, and plaintext rejection. The test pins
its generated local fixture certificate in memory rather than using the normal
client's persistent pin store. No real Tor, DNS query or production service
is used. Full platform regressions, secure destination/domain handling for
broader usage, operator UI and independent security review remain necessary.
