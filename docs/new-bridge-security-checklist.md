# New Bridge security acceptance checklist

Use for a fresh, operator-owned Bridge. The old host is reported blocked/unavailable, not hacked; there is no
confirmed compromise and no action on that host is required for this new
installation. Treat fresh credentials and keys as routine new-instance hygiene,
not as evidence of an incident.

## Fresh installation and management

- Install a reviewed, reproducible artifact for the intended platform. Confirm
  version, commit and package digest before opening any service. Keep production
  secrets outside Git, logs, diagnostics, exported profiles and installer files.
- Generate a new strong independent administrator credential, unique per-user
  Bridge credentials and new TLS private key/certificate for the new instance.
  Use new credentials, TLS keys and edge tokens for the replacement rather
  than depending on an unavailable host. If later confirmed compromise or
  retirement warrants revocation, invalidate old credentials on systems still
  under operator control and remove revoked accounts from managed clients.
  No compromise-driven revocation is indicated merely by a blocked host.
- Configure a valid HTTPS certificate for the intended hostname. Confirm
  hostname/certificate validation or the explicitly authorized pin and handle
  rotation deliberately. Never accept every certificate or suppress TLS
  verification just because a server is new.
- Restrict the administration interface to authorized management addresses or
  a private management network; require authentication and HTTPS. Review
  local service bind addresses, OS firewall and hosting firewall; expose only
  explicitly required ingress ports. Do not expose an unrestricted proxy or
  administrative interface. Back up configuration and data securely with
  separate secret management and tested restore procedures.
- Give clients their own accounts and stable device IDs; validate disabled
  account, expired account, device revocation, session/connection quota and
  replay handling. Establish log/redaction and authorization review policy.

## Shecan / Smart DNS and ingress choices

- **Bridge Smart DNS:** use only the operator's verified authorized provider
  resolver endpoints and approved domain scope; configure the account's Smart
  DNS choice permission and test ordinary/off vs approved/on. No provider
  discovery, automatic alternate routing or claim of live Shecan reachability.
- **Direct Smart DNS (no Bridge):** manually select the limited local
  authenticated SOCKS/HTTPS app profile only where the operator's current
  device/source IP is authorized by the provider. It is not whole-system VPN,
  system DNS alteration or leak protection; direct source IP is visible and
  applications must verify destination TLS. The scoped proxy and HEAD test
  are independent explicit choices; no silent transition to another route.
- **Cloudflare Worker/CDN:** use only the operator-owned hostname, fixed
  HTTPS origin and verified edge configuration. The protected native ingress
  requires both edge authentication and existing Bridge user HMAC; set the
  separate strong environment/Worker secret, exact origin Host/path, actual
  trusted peer ranges, and origin TLS/firewall controls. Default peer-IP
  accounting aggregates at the edge (use stable device IDs). Do not trust
  forwarded IP metadata without a separately validated operator contract.
  See [trusted-edge.md](trusted-edge.md) and the Worker template.
- **Managed pluggable transports:** the pilot is an opt-in lifecycle manager
  for an already authorized, verified local executable. It is not a tested
  public transport service or automatic fallback. Review its configuration
  and trust boundaries before activation.

## Evidence required before operational acceptance

1. Fresh credentials and TLS certificate verified on the new instance.
2. Unauthorized management/direct/edge access rejected; intended native
   client login, stable device and quota enforcement work.
3. Operator-selected ordinary and Smart DNS path behavior validated with an
   authorized source IP and representative approved destinations.
4. If chosen, live Worker WebSocket upgrade and verified TLS-to-origin,
   firewall/tunnel or mTLS trust controls; no public origin/proxy bypass.
5. Windows/client path and signed/reviewed package installation, recovery and
   rollback confirmed. Revoke temporary test credentials afterwards.

Local fixture tests alone do not establish live provider, Cloudflare CDN,
pluggable transport, Windows or customer-site acceptance. Keep unverified
modes disabled; establish independent fresh trust material for the replacement.
