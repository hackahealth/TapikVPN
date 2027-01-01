# TapikVPN explicitly authorized ingress selection (development slice)

Issue #34 foundation: a pure, default-deny pre-authentication selector in
`tapik_bridge.ingress_selection`. A locally enrolled profile can describe
multiple **operator-authorized** ingress endpoints with explicit fallback
order. This module does not discover providers, connect to real Workers,
open a VPN or replace the current BridgeClient transport. Windows, Linux,
Android, Chrome and the existing single-endpoint Bridge behavior remain
unchanged. No remote access or deployment is performed.

## Separate identities and endpoint attributes

Each immutable Endpoint binds an opaque identifier, approved kind
(`direct-wss`, `owned-cdn-wss`, `worker-wss`, or metadata-only
`pt-candidate`), logical Bridge Ed25519 public-key fingerprint, dial host and
port, TLS verification name (SNI/SAN), HTTP Host, fixed WebSocket path,
exact pre-enrolled endpoint certificate SHA-256, locally approved owned/managed
trust class, and expiry. All these fields and fallback order participate in
the consent revision hash. The endpoint schema has no arbitrary URL,
userinfo, query string, redirect, public proxy, plaintext switch or route
activation instruction. Canonical host/path validation restricts ambiguous
input. Edge TLS/HTTP identities must be explicit domain names; the socket
dial host may differ, as may the authorized TLS and HTTP names.

New multipath endpoints require verified TLS CA/hostname **and** explicit
certificate pin; self-signed TOFU, disabling certificate validation, and pin
replacement are not alternative routes. Existing single-endpoint profiles
retain their current behavior until explicitly migrated; no new implicit
downgrade is performed. Certificate rotation or a changed profile requires
fresh trusted enrollment and consent.

In addition to TLS, the logical Bridge identity must prove possession of
the independently pinned Ed25519 key. `proof_message` is a versioned,
domain-separated signed challenge containing the exact endpoint binding,
fresh random 32-byte nonce and proof stage (probe or application channel).
Successful preflight does **not** authorize the later channel. Before
sending any credentials the actual selected credential-free TLS socket
must have its own fresh channel-bound proof. A profile/endpoint signing key
must be independently enrolled; a Worker certificate alone only authenticates
the Worker edge, not the backend Bridge. The eventual Bridge proof protocol
must sign only authorized endpoint bindings and keep the Bridge private key
in the owned server, never in the Worker or client.

A terminating CDN or Worker can observe traffic delivered to that edge.
Even a valid backend challenge does not turn edge TLS into end-to-end
confidentiality past the terminator; authorize only an operator-owned edge
with an explicit trust decision. End-to-end protocol encryption and actual
Worker/Bridge proof transport are separate integration gates.

## Selection, closure and authentication contract

- Default disabled; supply an explicit enabled saved plan and the user's
  confirmed exact revision. Order contains only selected authorized IDs,
  with at most eight endpoints. Adapters declare their implemented ingress
  kinds explicitly; no adapter capability by default. A PT candidate can
  be represented but never attempted by this initial release.
- Provide a live local `Authorization` snapshot callback (current profile
  revision, trusted UTC time, local revocations, and optional **already
  signature/sequence-verified** catalog). A required missing, expired, revoked
  or mismatched catalog or endpoint stops the attempt. Catalog metadata may
  authorize only locally bound matching owned/managed IDs, never provide a
  new URL, credentials or automatic public route. The caller owns persistent
  replay floor, trusted time and revocation state.
- The trusted preflight callback has no application credentials and must close
  all sockets before returning evidence; if it reports network unavailability
  it must positively acknowledge closure. Each attempt has at most fifteen
  seconds, with a one-second cancellation-cleanup grace. Acknowledged closure
  on unavailability/timeout alone permits the next explicitly selected ID.
  CA/pin/Bridge identity mismatch, unauthorized endpoint, changed profile,
  unknown adapter, incomplete cleanup, all unavailable or cancellation fails
  closed. Do not hide a security failure behind another endpoint.
- On success `select` identifies one candidate only. `begin_channel` creates
  a fresh challenge for the selected endpoint. The future adapter must open
  the exact authorized socket with a bounded deadline, independently validate
  real TLS and identity proof on that same socket, and call `grant_channel`
  before the existing authorization cookie/token or application request.
  Never reuse preflight proof, or substitute an endpoint or socket after grant.
- Once the channel is pending, granted or blocked, the selector is consumed;
  it cannot restart or switch, even after authentication fails. A future
  connection lifecycle must confirm old authenticated streams, sockets,
  route/process teardown, unchanged Kill Switch protections and obtain fresh
  explicit user consent before constructing a new selector. No cross-ingress
  migration or silent direct fallback is implemented.

## Remaining integration work

The current Python BridgeClient uses its legacy domain/host/SNI and TLS
certificate handling before the HTTP authorization cookie, and has no
independent Bridge identity challenge on a credential-free socket. Do not
wire this policy over the present credentialed `test()`/PING method:
it cannot prove the logical Bridge before sending application authentication.
Add and test a separate bounded pre-auth backend proof exchange and strict
transport adapter first. Bind evidence to real verified peer certificates and
the exact live socket; a trusted in-process callback reporting flags is not
itself transport verification. Extend other clients only after their trusted
identity enrollment, revocation persistence, UI consent, cancellation,
protection and teardown gates are proven. Do not add a Worker deployment,
public provider discovery, new external endpoints or activation yet.

## Tests

`python -m unittest discover -s tests -p test_ingress_selection.py`

Tests use synthetic authorized identities and mocked adapters, one actual
loopback TCP refusal with explicit next-candidate selection, and a local
TLS CA/hostname/pin plus Ed25519 proof fixture (including rejected wrong
hostname). The TLS fixture is a lab challenge exchange, **not** the existing
Bridge WebSocket protocol or functioning Worker/CDN route. No external
provider, real credential or customer route is used. Actual client,
server, Worker/CDN/transport adapter, Kill Switch and field acceptance
remain pending.

### Rev07 Android distinction

Android now offers manually chosen, operator-authorized WSS ingress profiles
(see [ANDROID_MULTI_INGRESS.md](ANDROID_MULTI_INGRESS.md)). This is a separate
actual TLS-host/CA-verified selection with existing native Tapik authentication;
it does not implement this module's independent Ed25519 backend proof, automatic
pre-auth endpoint fallback, or a claim of verified live provider operation.
