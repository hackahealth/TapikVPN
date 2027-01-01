# Android explicit multi-ingress WSS development (#34)

A saved native Tapik TLS profile can select one explicit ingress mode in the
Android profile editor. Create separate saved profiles for multiple authorized
routes; the saved-route picker displays each profile's mode alongside its Smart
DNS choice. Selection is not connection; Android's existing explicit consent,
revision binding, permission and Always-on revalidation remain in effect.

| Mode | TCP destination / TLS peer |
|---|---|
| Existing Bridge settings | Existing direct transport behavior retained, including legacy TOFU where previously selected |
| Direct verified WSS | Saved Server + Port; explicit certificate Domain is TLS SNI and HTTP Host; saved WSS path (default root) |
| Owned CDN WSS | Explicit public ingress DNS hostname, TCP 443, verified actual hostname, exact saved ingress path |
| Operator-owned Worker WSS | Explicit public Worker hostname (including operator's custom domains), TCP 443, verified actual hostname, exact saved ingress path |

No Worker or CDN address is hardcoded or discovered. Logical Bridge server, account
and inner Tapik auth stay those of the saved profile; the alternate ingress's
actual TLS peer and Host are separately configured, used for the sole numeric
dial and shown in Android. A Cloudflare Worker, CDN or reverse proxy terminates
outer TLS and may see authenticated Tapik protocol traffic, including the
time-limited authentication token. System CA and hostname verification prove
the selected ingress's certificate identity, not an independent cryptographic
identity of its forwarded logical Bridge. Use only an operator-owned or expressly
authorized trusted ingress. New modes require native Tapik TLS, explicit local
authorization, no automatic fragmentation, a valid public peer, and an exact
bounded path. URI credentials, literal/non-public CDN hostname, arbitrary
redirects, path traversal/query/fragment, mixed public/private DNS answers and
malformed stored mode/permission fail closed. The editor requires re-confirming
ownership/trust on save, and edits invalidate the checkbox.

The client uses the existing protected socket and authenticated Tapik WebSocket
transport, with system trust, HTTPS endpoint identification, explicit actual peer
SNI and Host, verified upgrade/accept headers and no redirects. New ingress modes
require modern authenticated multiplexed Tapik sessions; they do not fall back
to the legacy one-connection-per-stream carrier, another ingress, direct logical
Bridge, alternate protocol or unverified TLS. The initial logical Bridge and
actual peer are distinguished in the UI; legacy configurations retain their
existing behavior. Auto selection does not discover, probe or choose explicit
ingress profiles; select and connect them manually. Existing independent Tor
is separate; PT direct shims such as obfs4, WebTunnel and Snowflake are not
operational ingress options in this Android client. No public feed, external
provider, new Worker deployment, or production network was accessed.

Local validation: eight new Kotlin/JVM ingress fixtures plus existing route and
diagnostics policies (33 total) passed using synthetic endpoint/address/upgrade
data, before a cloud executor reset. Source reconstruction preserves the policy
and fixtures; actual Android Gradle, serialized profile, CA provider, authorized
Worker/CDN forwarding, Android route and device acceptance remain separate.
The two actual Profile serialization tests run in Android CI, not the standalone
JVM compile. Static source checks verify UI labels, profile fields, guarded
actual endpoint, authentication placement, no discovery/fallback and revision
integration. No release or operational endpoint verification is asserted.
