# Fixed Cloudflare Worker ingress (opt-in template)

Status: local mocked Node tests only. No deployed Worker, real Cloudflare
account, origin, credential, network connection or runtime acceptance.

## Scope and trust

The URL serves only an operator-owned HTTPS/WSS Tapik Bridge origin on a fixed
hostname and fixed path, port 443. It is not a general HTTP proxy, relay to
user-selected origins, CONNECT endpoint, VLESS/Trojan ingress, or independent
Bridge authentication service. The native Bridge's HMAC cookie, timestamp,
nonce replay protection, user/device permissions and quota/egress controls
remain authoritative. The edge marker is additional origin authentication,
not a replacement for Bridge login.

Cloudflare terminates client TLS and initiates separate validated HTTPS to the
origin. Its infrastructure and Worker can see the application-level signed
Bridge cookie, connection metadata and WebSocket traffic; this does NOT
preserve a direct client-to-origin TLS trust boundary. HMAC cookies are
time-limited bearer material, and the signed body includes username. Choose
this only if that provider trust boundary is acceptable; do not forward real
credentials or production traffic before consent and review.

The Worker constructs a new header allowlist; caller-supplied edge-auth and
forwarded headers never copy through. Cloudflare may independently inject
network metadata on subrequests, so the Bridge must not trust all forwarded
addresses or those headers as authorization. The integrated origin gate
([trusted-edge.md](../../docs/trusted-edge.md)) uses default peer identity,
not inferred end-user IP. Require the separately configured edge secret and
ordinary Bridge authentication, restrict direct
origin ingress as appropriate, never forward the marker to decoy/downstream
services or log it. Do not place a shared token in the client, source,
configuration examples, request path, URL query or telemetry.

## Explicit operator setup (not automatically run)

1. Provision an operator-owned dedicated HTTPS origin with valid CA TLS,
   a separate ingress hostname and exact non-root Bridge path. Verify origin
   certificate and actual marker enforcement, without disabling normal auth.
2. Configure the matching high-entropy server-only marker via a private
   Worker secret binding named TAPIK_EDGE_AUTH (43-128 base64url characters,
   generated securely, never committed). Configure the same independently
   stored value at the Bridge's dedicated ingress. Do not permit the marker
   to override HMAC, user/device restrictions or other protocol routes.
3. Set TAPIK_ORIGIN_URL (canonical https://hostname/bridge-path, no query,
   fragment, userinfo, or custom port), TAPIK_INGRESS_HOST (public exact DNS
   hostname) and TAPIK_INGRESS_PATH (exact non-root path). Configure a
   dedicated Cloudflare route/custom domain under the operator's account.
   No default origin, route, secret or enabled public preview exists.
4. Only after review and with operator authorization, set
   TAPIK_INGRESS_ENABLED=true. Use a lab Bridge account and low-risk synthetic
   workload to verify origin marker and actual native HMAC login, certificate,
   101 acceptance, WebSocket frame transfer, reconnect, idle/close behavior,
   rejected markers and direct-origin isolation. Verify logs do not store
   cookie, marker, payload, or customer identifiers. Restrict or disable
   observability and inspect provider retention/account policy.
5. Client uses the exact public HTTPS/WSS host and configured path, ordinary
   Bridge login only, with normal CA certificate checks. Rollback: disable
   ingress binding/route, revoke the edge secret and return explicitly to the
   previously approved direct Bridge route. The template cannot install or
   automatically change a client profile.

Only a valid WebSocket upgrade is forwarded. Redirects are never followed;
non-101 responses are discarded and converted to empty generic errors. The
official Workers runtime can directly return the fetch Response with attached
WebSocket intact; there is no custom frame relay. The Worker does not print
logs. A fixed 10-second fetch abort bounds the upgrade wait in the Worker;
provider runtime behavior and complete end-to-end timeout remain unverified.

## Service constraints

Review account-specific [terms and policies](https://www.cloudflare.com/terms/)
and [Workers limits](https://developers.cloudflare.com/workers/platform/limits/)
before deploying. This does not promise the intended workload is permitted,
unlimited or free. WebSocket upgrade invokes the Worker; each reconnect can
count as a new request. Request/CPU usage, per-account limits, upstream costs,
provider traffic policies, outages and network availability must be monitored.
See [pricing](https://developers.cloudflare.com/workers/platform/pricing/).
The Workers [Response documentation](https://developers.cloudflare.com/workers/runtime-apis/response/)
describes WebSocket pass-through. Test actual runtime compatibility and limits
before any deployment; no guarantee of sustained session or performance is
made. Keep egress controls and operational logs on the Bridge with redaction.

Local offline tests: `node --test deploy/cloudflare-worker/test/worker.test.mjs`.
