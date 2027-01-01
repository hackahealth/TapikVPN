# Named egress policy — lab adapter only

The Bridge already has server-owned upstreams (direct, SOCKS5, HTTP, Tor and
sing-box/link runtime), destination rules and per-account defaults. It also has
a legacy optional direct fallback. Adding a client-selected egress without a
separate authorization and fail-closed path would let clients override
administrator intent or unexpectedly exit directly.

`tapik_bridge.egress_policy.EgressPolicy` is an opt-in, isolated adapter for future
integration, not a live change to the Bridge or wire protocol. The module receives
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

Integration contract (not implemented):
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
   carry a client-selected name; default when absent is the operator's approved
   policy default. Never accept endpoint/credential overrides. Expose only
   user-authorized names, without provider details or secrets. Recheck the live
   registry and authorization when a connection opens; also revoke long-lived
   sessions on permission changes. Do not change shared wire protocol or UI in
   this branch.
4. Bind destination validation, DNS handling and accounting to existing server
   connectors. `open_tcp` dispatches exactly one selected route and never retries
   direct on named-route failure. Catch `EgressDenied` as forbidden; upstream
   failures are connection failures, never direct. No use of legacy
   upstream_fallback for an opt-in policy. Ensure every supported ingress follows
   the same policy, including native mux and alternate protocols. Until UDP,
   DNS, GRE and other ingress paths are integrated and fail-closed tested, they
   must not silently bypass the opt-in policy; leave production mode disabled.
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
do not resolve on a direct path and assume privacy. Bridge integration
must design consistent DNS/target resolution, authenticating and auditing
the selection before enabling this path and ensure all other ingress paths
are denied or enforced when enabled. The existing Bridge server, UI and
wire protocol do not yet invoke this parser; this means adding the proposed
config alone cannot enable the feature.

The isolated tests use the actual `UpstreamRouter.configure/get` with
already-running local mock endpoints, a SOCKS5 proxy fixture that forwards
only to a synthetic TCP loopback target, malformed SOCKS replies, route
configuration, account/endpoint drift and unsupported transports. Run
`python -m unittest discover -s tests -p 'test_egress*.py' -v`.
No real Tor network, external DNS, provider, credentials or deployment is
used. No production networking or end-to-end Bridge client test is claimed.
