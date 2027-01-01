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
