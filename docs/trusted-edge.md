# Trusted edge origin admission (native Bridge)

Optional, disabled by default. The native Bridge user's normal HMAC cookie,
replay protection, permitted ports, account eligibility, quota and device
limits remain required. Edge admission alone never authenticates a Bridge
user or establishes an open proxy.

## Operator configuration

The following is a **fragment**, not an entire server configuration; example
is a local cloudflared/reverse-proxy hop terminating external HTTPS and
forwarding to this Bridge only on its dedicated loopback listener. Do not
copy it onto a publicly bound cleartext listener. Replace the Host and path
with exactly those used by the operator-owned upstream HTTPS origin.

```json
{
  "listen": "127.0.0.1",
  "port": 443,
  "tls": false,
  "path": "/bridge",
  "trusted_edge": {
    "enabled": true,
    "ports": [443],
    "peer_cidrs": ["127.0.0.1/32"],
    "host": "origin.example.org",
    "path": "/bridge",
    "secret_env": "TAPIK_EDGE_AUTH",
    "allow_loopback_http": true,
    "client_ip_mode": "peer"
  }
}
```

For a public HTTPS origin or a non-loopback reverse proxy, keep TLS enabled
at the Bridge and `allow_loopback_http: false`. Configure the precise
authorized actual peer CIDRs using the operator's verified provider/network
route inventory. Do not put arbitrary Internet ranges in the allowlist.
A valid TLS origin certificate, origin firewall rules or authenticated
cloudflared tunnel/origin mTLS are separate deployment controls; HTTP
headers do not establish those controls. For loopback cleartext the bind
address must be an explicit IPv4/IPv6 loopback and configured peers must be
exact loopback host addresses; local processes able to obtain the secret
would be trusted, so secure the host and secret store. Bind/TLS changes
require restart, as before.

Supply the **same independently generated high-entropy secret** (43–128
URL-safe ASCII characters, e.g. a cryptographic random 32-byte token encoded
base64url) in the server's protected `TAPIK_EDGE_AUTH` environment value and
in the Worker secret store. Never commit it, log it, embed it in a client
profile or send it by URL. The configuration holds the environment reference
and the in-memory policy stores only its digest. Missing, invalid or changed
live secret fails admission until the valid policy is reloaded/restarted.

The dedicated protected main ports accept only:

- Actual socket peer within the explicit allowlist, and **origin TLS** except
  for the explicit locally bound loopback exception above.
- Exact HTTP/1.1 GET, configured Host (origin authority including port only if
  used), exact path with no query, valid WebSocket upgrade/version/key,
  unique headers, no request body/transfer encoding, and the operator's
  `X-Tapik-Edge-Auth` authentication marker, checked via constant-time digest
  comparison. The remote Worker must strip caller-controlled edge markers.
- Then the normal Bridge user HMAC cookie and existing authorization flow.
  Standard VLESS/Trojan/HTTP/SOCKS/raw TLS ingress and the configured fallback
  backend are not enabled on protected ports. Denied protected traffic
  receives a local failure/close; secrets are never forwarded to fallback.
  A supplied edge auth header on an ordinary HTTP ingress is refused too.

Other configured main/proxy ports remain legacy direct access if the operator
chooses to expose them. They use actual socket peer identity and **ignore
untrusted CF-Connecting-IP/X-Forwarded-For** for accounting. Previously those
headers could influence identity; this is an intentional spoofing correction,
not a new direct-client credential requirement.

## Identity behind Cloudflare

The repository Worker template sends a fixed operator-configured HTTPS origin,
a native Bridge credential cookie, standard WebSocket fields and a server-only
edge marker; it omits incoming forwarded-IP values. Its platform may inject
synthetic or chained CF metadata. Set `client_ip_mode: "peer"` (also default):
all forwarded IP metadata is ignored, actual edge peer IP is recorded.
This works even if no forwarded header is present. IP-based logs/legacy
device fallback aggregate by edge socket peer, not original end-user IP.
Use stable device IDs for modern clients; account quota, device and
connection enforcement continue independently of edge identity.

Only an operator who has verified an upstream proxy's authoritative
forwarded-IP contract should set `client_ip_mode: "forwarded"`. In this
mode, after the same actual-peer and edge-secret authentication succeeds,
accept one canonical public unicast address in CF-Connecting-IP or
X-Forwarded-For (or both if equal); no lists, conflicting/duplicate headers,
private/special addresses or missing values. The authenticated edge must
overwrite/remove all client-supplied versions; this explicit forwarded mode
is **not established by the current Worker template**. Never enable it only
because ordinary Cloudflare DNS/CDN is present.

## Reload, rollback and acceptance

Changing edge policy or secret invalidates all active/pending main/proxy
ingress sessions so reconnect is required; an invalid attempted enable or
rotation pauses ingress fail closed rather than silently retaining direct
access. Apply a valid corrected policy, or explicitly roll back to
`"trusted_edge": {"enabled": false}`, to resume. Rollback does not itself
change public firewall exposure; confirm the direct ports are intended.
Existing rules for user/port/account configuration and TLS/listen restart
still apply. Keep direct mode and trusted-edge ports independently scoped.

Tests:
`python -m unittest discover -s tests -p 'test_trusted_edge.py' -v`.
The synthetic local suite tests actual native WebSocket HMAC/PING/MUX and
local TLS certificate handshake, live quota/device and replay controls,
trusted peer mismatch, no-forwarding Worker-compatible path, strict forwarded
mode, spoofed direct headers, denial before proxy/decoy, and pending/active
session revocation/rollback. No live Cloudflare or external service was
contacted. Worker 101 upgrade, real operator TLS/origin firewall/tunnel,
secret provisioning/rotation and actual path behavior require separately
authorized deployment and field verification.
