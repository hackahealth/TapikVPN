# Named egress policy — authenticated TCP lab modes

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
   the Windows desktop local-SOCKS selector described below uses it; other transports remain outside this feature.
4. Bind destination validation, DNS handling and accounting to existing server
   connectors. `open_tcp` dispatches exactly one selected route and never retries
   direct on named-route failure. Catch `EgressDenied` as forbidden; upstream
   failures are connection failures, never direct. No use of legacy
   upstream_fallback for an explicit session. Only native TLS/MUX supports this
   mode; UDP and ordinary DNS/GRE are denied. Named domains require the separate
   Tor-only approval below. Extending it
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
General DNS and other ingress modes are not integrated; limited Tor hostname
resolution is described below. Do not equate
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
SOCKS service. No Android support, link-based client mode,
automatic provider discovery, general DNS policy, whole-system
TUN compatibility or alternate ingress integration is claimed.

- No option means legacy Tapik/SmartDNS behavior, even for accounts that also
  have a grant. Grants authorize a selection; they do not impose an account-wide
  egress mandate. Existing server route rules remain the source of mandatory
  ordinary routing policy. This feature does not alter that policy for other
  sessions.
- The native authenticated TLS WebSocket PING and MUX hello may contain
  `egress_route` as one approved logical name. The server returns an explicit
  `egress` acknowledgement containing version 1, accepted true, the exact route,
  and capability `tcp-ip-only` (or the separately enabled `tcp-ip-tor-domain`
  below); errors retain non-OK status. The client requires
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
- Default numeric TCP mode: ordinary DNS requests (ports 53/853), domain
  targets, UDP and GRE are rejected. Optional bounded Tor domain resolution is
  below. There is no SNI-based target override, direct destination resolver or
  silent fallback. DNS encapsulated by an application
  inside arbitrary TCP/HTTPS is not detectable as DNS here. Do not use this
  mode as evidence of DNS-leak protection for a browser/system. An explicit
  SmartDNS on/off choice conflicts with named egress; they are separate modes.
  Inherited SmartDNS default is not used for explicit egress.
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


## Separately approved Tor domain resolution (lab candidate)

The existing local Tor SOCKS protocol defines remote name lookup using
SOCKS5 command 0xF0. Source: [Tor specifications, name lookup](https://spec.torproject.org/socks-extensions.html#name-lookup).
This returns a single IP in the SOCKS reply. The implementation sends
RESOLVE only to the approved existing loopback Tor endpoint and requires
a SOCKS5 success reply with one numeric public unicast address. It never
calls the system or SmartDNS resolver for the requested destination.

An additional operator opt-in is required:

```json
"egress_policy": {
  "enabled": true,
  "approved_routes": ["local-tor", "direct"],
  "tor_domain_routes": ["local-tor"],
  "users": {
    "alice": {"allowed":["local-tor"],"default":"local-tor"},
    "bob": {"allowed":["direct"],"default":"direct"}
  }
}
```

As before, this is only a fragment of a valid server configuration: the user
accounts and the corresponding *already-running local* Tor SOCKS endpoint
must exist. The new list must be a unique subset of approved existing Tor
routes, not ordinary SOCKS, direct, provider links or unknown routes. Missing
or empty list keeps numeric-only mode. Authentication, exact runtime binding,
account permissions and connection/byte accounting remain in force.
The no-auth local SOCKS endpoint must be under the operator's control;
the Bridge cannot independently authenticate a local process merely by
checking its address, port and declared type.

- The selected session now has the explicit capability
  `tcp-ip-tor-domain` only for that separately approved route. The updated
  client accepts both known capabilities but sends a domain request only after
  the current MUX session acknowledges the domain capability. A stale earlier
  PING reply, older server, missing capability or config revocation cannot
  silently enable it. Older clients expecting only the numeric capability
  will fail closed on the new capability; update both sides first.
- Initial domain mode is deliberately narrow: public ASCII multilabel
  hostnames on TCP ports 80/443, no IDN/punycode, Tor special `.onion` or
  `.exit` names, private/local names, arbitrary named ports, UDP/GRE, DNS
  port 53/853 or remote DNS APIs. No direct destination DNS fallback.
- Before RESOLVE, the server denies conflicting/ambiguous applicable
  domain-routing policies; after RESOLVE, it checks all applicable domain
  and resolved-IP matches, denying blocks or routes different from the
  selected Tor name. Since opaque/encrypted TCP cannot prove the eventual
  application-level hostname, any applicable domain rule selecting a
  different route is conservatively denied even if its suffix doesn't match
  the requested host. Numeric-only mode still rejects applicable domain
  policies where it cannot establish the name. This prevents guessing a
  route based on a client-supplied name and is not a full application filter.
- The returned address must be public unicast (including conservative IPv6
  special/transition exclusions), even when `allow_private` is true for
  ordinary or numeric sessions. Malformed/error/domain replies and local,
  private, multicast or otherwise nonpublic results fail closed. After
  resolution the Bridge rechecks the same registry binding and policy, then
  issues a numeric CONNECT to that same approved local SOCKS endpoint.
  There is no direct connection to the public IP and no second DNS lookup.
  No retry through another route or fallback. A reload/revocation during
  resolution prevents the CONNECT.
- The application's TLS stream is relayed unchanged, including its original
  TLS hostname; the application remains responsible for verifying the
  target certificate. This is not a guarantee of application-layer policy,
  universal DNS leak protection, anonymity, reachability or Tor circuit
  isolation. An approved Tor runtime is trusted; one SOCKS resolution reply
  is not independent DNSSEC proof, does not enumerate every RR, and numeric
  CONNECT through the same runtime does not guarantee the same Tor circuit
  or exit. Existing client-side resolution outside an explicit named request
  and arbitrary DNS encapsulated in TCP/HTTPS are not controlled by this mode.

Synthetic test command:
`python -m unittest discover -s tests -p 'test_tor_domain_egress.py' -v`.
The mock Tor SOCKS listener returns only synthetic public-IP answers and maps
the exact validated numeric CONNECT locally to an echo or TLS fixture.
Tests exercise the real native TLS/MUX and local SOCKS entrypoint, IPv4 and
IPv6, preservation of actual inner TLS SNI and certificate verification,
wrong/missing/private/special answers, route/device/account/transport denial,
and resolution interrupted by policy revocation. They neither contact a
Tor network nor use an external DNS service or external destination. A real
operator-controlled Tor runtime and platform/UI testing remain release gates.

## Windows saved profiles — next development increment

The native Windows profile editor offers a single Bridge route choice:
legacy/default (inherit); ordinary Bridge (Smart DNS explicitly off, if
granted); Bridge Smart DNS (explicitly on, operator-configured provider,
if granted); or an operator-approved named upstream. A standalone/direct
Smart DNS option remains disabled. Do not infer availability from the
saved choice. Existing profiles with no named route retain their old behavior.

Named upstreams have a separate **local SOCKS-only** path. Turn TUN off,
select native Tapik Bridge and TLS, enter the exact operator-approved name
and confirm the scope at each manual connection. No automatic selection,
Emergency mode, alternate transport, Smart DNS conflict or old-server
fallback is allowed. The TLS/MUX session must acknowledge the route and
capability before readiness. The dynamically assigned loopback address
and exact numeric/domain capability are shown only while a live MUX
session supplies it. Existing recovery state blocks startup instead of
being changed.

No Windows system proxy, firewall, TUN, DNS or route edits are made by
the named path. It does not provide whole-device protection: other
traffic preserves its existing paths, and any local process can use the
unauthenticated loopback SOCKS port. Configure the intended applications
explicitly. The numeric and optional Tor domain limitations above still
apply; no live upstream, provider security or universal browsing is
claimed. This candidate is verified by portable profile/connection-path
tests only; actual Windows UI and application interoperability remain
acceptance gates.

Regression: `python -m unittest discover -s tests -p 'test_windows_egress.py' -v`.
