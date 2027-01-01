# Emergency Connect: offline TapikPool metadata (phase 1)

This module is an isolated, offline foundation for issue #30; it is **not**
a working emergency connection mode. The current Windows/Linux/Android clients
and Bridge keep their existing behavior. No public catalog, credentials, URLs,
endpoint discovery, network probes or tunnel routes are added.

`tapik_bridge.emergency_pool.verify_catalog` accepts bounded UTF-8 JSON bytes
containing base64 `payload` and `signature`. An application must independently
enroll an Ed25519 public key and pass it to the verifier. The signature covers
the exact decoded payload, preceded by the ASCII domain
`TAPIKVPN:pool-metadata:v1` and one null byte. The payload is a strict object:

- `version`: integer 1; `sequence`: positive monotonically increasing integer.
- `issued_at`, `expires_at`: UTC Unix seconds; validity at most 24 hours.
- `entries`: at most 256 objects, each an opaque identifier, trust class
  (owned/managed/public), and expiry within the catalog validity period.
- `revoked`: up to 256 opaque identifiers prohibited even if in entries.

Unknown fields, duplicate fields/IDs, bad signatures, expired or future catalogs,
rollback and same-sequence conflicts fail closed. A same-sequence reload must
match the stored SHA-256 payload digest. The embedding client must preserve the
highest accepted sequence and digest atomically across restarts, independently
of catalog retrieval. It must also maintain local revocations and independently
trusted time. Revocation freshness is bounded by validity; a cached catalog
cannot detect new remote revocations until refreshed.

`eligible_ids` is a pure authorization filter, not a route selector. It returns
only unexpired IDs explicitly selected by the user and whose locally assigned
trust agrees with the signed metadata. The feature is disabled unless explicitly
enabled; public IDs need an additional opt-in; both catalog and local revocation
lists are honored. The caller must supply only verified catalogs and validate
against the current pinned key/rollback state again immediately before use.

A publisher's signature does not establish provider trustworthiness. No return
value implies reachability, encryption, anonymity or permission to send traffic.
An empty result or any verification error means stop; never fall back silently to
direct or unknown public connectivity.

## Local tests
`python -m unittest discover -s tests -p test_emergency_pool.py`

Tests use only synthetic metadata and ephemeral Ed25519 keys; they perform no
network operations. Production integration remains deliberately open: trusted
enrollment, key rotation, persistent replay and revocation state, explicit UI
consent, isolated reachability tests, safe routing/kill-switch integration,
and platform-specific validation. No release or CI invocation is required for
this metadata-only step.

## Phase 2: POSIX replay-state cache

`tapik_bridge.emergency_cache.CatalogCache` adds durable metadata state to
the offline verifier. Enrollment is an explicit operation requiring a
**new dedicated directory** under a user-owned, trusted location and an
independently enrolled Ed25519 key. Opening an existing cache never enrolls,
resets or repairs it. State and lock are regular, single-link files owned by
the effective user, mode 0600; directory mode 0700. Symbolic links at the
directory/file boundary are rejected. All state operations use the opened
directory descriptor and hold an exclusive advisory file lock. State updates
write a new private file, fsync it, atomically replace the old file and fsync
the directory before returning. The lock file persists across restarts.

The state binds the key fingerprint, highest accepted sequence, exact payload
digest, accepted time, and signed envelope. Even an expired stored envelope
must authenticate at its accepted time before a replacement is considered.
An invalid download, conflicting sequence, wrong key, malformed state,
missing state or backward supplied time fails closed. An expired catalog may
be replaced only by an otherwise valid non-rollback catalog; it cannot be
used to authorize IDs. Key rotation/recovery must be handled as a distinct
trusted administrative operation and is deliberately not implemented.

This cache protects against accidental corruption, normal concurrent processes
and access by unrelated nonprivileged users on a suitable POSIX filesystem.
It is not an anti-rollback trust anchor against a malicious local account,
administrator, snapshot rollback or loss of the whole directory; independently
trusted enrollment and durable external state are necessary for those cases.
The caller supplies trusted time. No network filesystem guarantees are claimed.
The client must still require explicit per-ID local authorization; the cache
stores no credentials or locally granted permissions and never connects.

Windows intentionally rejects this implementation until an equivalent
Windows ACL, file-lock/atomic-replacement implementation is built and tested.
Neither the Windows UI nor automatic route selection has been changed.

`python -m unittest discover -s tests -p 'test_emergency*.py'` exercises
synthetic signatures and real isolated temporary POSIX cache directories,
including competing writer threads and processes, expiry, failed writes,
invalid state, incorrect key and permissions.

## Phase 3: explicit Windows saved-profile connection

Settings now includes **Emergency Connect (selected saved profile)**. It does
not scan catalogs or select a provider. Select an existing user-saved Tor
profile with TUN enabled or a WireGuard profile, then explicitly confirm its
displayed name and protocol for one attempt. A changed selection invalidates
consent. Automatic profile overrides, runtime downloads, automatic diagnosis
after failure, Tor's System Proxy fallback and any change to selected-services,
split, domestic or update bypass during the attempt are not used.

The feature requires Administrator, installed runtime, full-system mode,
Strict Kill Switch and Anti-Leak enabled, split and direct bypass disabled, and
no unresolved Kill Switch, Anti-Leak or proxy recovery state. It refuses an
existing protection lock instead of unlocking it. Ordinary Auto Connect and
manual connection behavior remain unchanged.

This is **not** pre-connection leak protection: like the current standard
Windows client, protection activates once the tunnel has started. A failed
first attempt does not establish protection. Only saved Tor/WireGuard
profiles use their normal transport startup; network reachability, trusted
provider identity, actual Windows firewall, DNS/IPv6 and adapter behavior
still require isolated Windows acceptance. No public catalog or untrusted
configuration is automatically discovered, downloaded or applied. The
offline catalog cache is not consumed by this button. Automatic failover
and pre-connect fail-closed network lifecycle are separate release gates.

`python -m unittest discover -s tests -p test_emergency_connect.py` runs
pure eligibility tests and actual selected Windows methods with mocked dialogs,
runtime/process, networking and thread creation. These tests do not perform
a real Windows connection.

## Phase 4: Android Tor policy (runtime integration deliberately pending)

The Kotlin/JVM `EmergencyTorPolicy` and its tests establish an offline
contract for an opt-in action using the user's selected **saved Tor** profile.
No Android APK, menu action, service dispatch, routing change, public catalog
or profile discovery is enabled by this commit. WireGuard is excluded in this
slice: its Android backend runs its own VpnService, requiring separate
lockdown and restart acceptance.

The policy requires an exact local profile ID and in-memory SHA-256 revision,
fresh one-shot affirmative consent (atomic consumption prevents replay),
Android API 29+, Tor ABI support, idle state, full-system/all-apps mode,
domestic bypass and hotspot sharing disabled, current VPN permission, and
both Always-on and Block connections without VPN verified in the owning
Android VpnService. Missing or unknown lockdown state denies authorization.
An explicit durable restart-hold marker must also be committed before any
Tor bootstrap. System-started restarts while that marker exists or cannot
be safely read must not choose a different selected profile.

**Next integration/acceptance draft:**

1. MainActivity adds a separate localized action and preview of the current
   saved Tor profile's name; affirmative confirmation binds its exact
   in-memory revision. No action follows a cancel, activity recreation, or
   changed selection. Revalidate after any Android VPN permission dialog.
2. TapikVpnService receives only a one-attempt in-process authorization
   bound to that saved profile; independently rechecks the current profile,
   real API-29+ protection state and full-system settings. Use a dedicated
   private durable restart-hold state, confirm persistence before bootstrapping,
   consume permission exactly once and reject replay.
3. Existing service currently reads the selected profile on system-initiated
   Always-on start, so restart handling must explicitly fail closed with a
   hold marker (including malformed state) before any fallback can occur.
   Clear a marker only by a separately intentional normal-mode selection or
   a fresh emergency request, never on transport failure or process death.
4. Existing TorTunnel starts Tor before establishing the VPN interface,
   and applyAppFilter excludes the owning app itself. On isolated Android
   devices check that OS lockdown actually blocks other apps through initial
   bootstrap, failure and process death, and that owning-app Tor bootstrap,
   TUN engine, DNS/IPv6 and TCP work without silently relaxing lockdown.
   Do not turn off Always-on or Block connections without VPN to make Tor work.
   Show the active route/profile in the UI, including denied or disconnected
   state; no substitution, direct fallback or public config acquisition.
5. Build an Android APK with the normal Gradle/SDK toolchain and execute
   real-device network and restart tests before wiring the action for users.
   Current policy tests do not verify the Android service, runtime permissions,
   OS routing, protection or APK build.

Tests were run as actual JVM JUnit tests using Kotlin compiler 2.0.21
(the repo's configured Kotlin version); the Android SDK was unavailable.
The test class is under the standard Android JVM unit test directory, so
it can also run with the normal Android unit-test task when available.

## Phase 5: Android visible normal-route choice and permission binding

The Android toolbar now offers **Choose saved route** (English and Persian).
It lists only existing configured Tapik Bridge profiles (including their
supported Bridge transport variants) and saved Independent Tor profiles on
supported processors. Other profiles remain available in the normal profile
list. Selecting an item requires confirmation, persists only the selected
profile, and starts no tunnel itself. Android's existing system Always-on
behavior may reuse the saved selected profile; the confirmation explains this.
The normal Connect button remains the independent connection action.

The selected route label and the service-owned active profile identity are
distinct. While connecting/connected, MainActivity shows the exact immutable
profile title and route class reported by TapikVpnService, not a prediction
based on the currently selected UI row. Bridge transport negotiation remains
the existing behavior; this label is not a verified external exit address.

The permission callback is bound to the exact local saved profile snapshot:
one explicit attempt, unchanged profile identity/revision, and no competing
active connection. A changed/deleted profile, denied or missing permission
request after activity recreation, or replayed callback cannot substitute a
different profile. Auto's existing one-session fragment override remains
supported, but its other profile fields must match the saved choice. These
normal chooser changes do not discover providers or download public configs,
change firewall/Android lockdown, or add a fallback route.

The previous Emergency Tor policy remains **disabled/unwired**: the normal
chooser does not imply that Always-on/Block without VPN, pre-TUN bootstrap
or leak protection has been verified. Full Emergency activation remains
blocked on the service/restart marker integration and real Android
lockdown/routing tests described above.

Local Kotlin/JVM tests (`SavedRouteChoiceTest`) exercise route classification,
availability and one-shot permission identity. The existing Android APK
workflow additionally opens the route chooser on a fresh emulator and checks
that an empty profile list does not start or invent a route. This emulator
check does not test Tor connectivity, lockdown, network routing or a
customer configuration.

## Authorized HTTPS metadata source adapter (isolated pilot)

`tapik_bridge.emergency_source` adds a separately callable, opt-in **metadata-only**
adapter, not provider discovery or a connection mode. There is no default URL,
automatic scheduler, UI integration, endpoint scan, config acquisition, credential,
traffic rerouting or live provider test. An operator must independently enroll
the catalog signing key using the existing POSIX `CatalogCache` and explicitly
configure and authorize **one** bare HTTPS origin on port 443.

- `refresh_authorized_catalog(origin, enrolled_cache, enabled=True)` retrieves
  only `/tapikpool/catalog.json` from that origin. Inputs must be a public DNS
  hostname, optionally ending in `/` or specifying port 443: no arbitrary paths,
  literal IPs, userinfo, non-HTTPS, other ports, query, fragments, redirects, local
  names or proxies. A catalogue or response cannot choose the next URL.
- DNS is resolved once with a bounded caller deadline; **all** returned addresses
  must be ordinary public destinations. A private, loopback, link-local,
  multicast, scoped or unsupported translated/tunneled IPv6 answer rejects the
  whole lookup. Connections use only those checked numeric addresses; TLS
  validates the certificate chain and the original configured hostname (SNI),
  with minimum TLS 1.2. There is no second hostname resolution for the connect,
  no certificate bypass, Authorization header or cookie. A public DNS name and
  certificate do not themselves make a provider trustworthy or guarantee local
  routing safety.
- The complete DNS/connect/TLS/read operation has an absolute 12-second network
  budget, 16-KiB header cap and 128-KiB signed envelope cap. A blocked OS
  resolver may outlive the caller, but only one resolver worker can remain
  outstanding; later attempts cannot create unbounded DNS threads. The narrow
  HTTP/1.x response contract is exactly 200 with a single explicit positive
  Content-Length within the cap, UTF-8 JSON content type, identity encoding,
  no Transfer-Encoding and no Location. A truncated/oversized body, malformed
  or duplicate header, unsupported response or expired deadline fails closed.
  Header and body reads retain the absolute deadline even on trickle responses.
- Retrieved bytes always pass through the already enrolled durable cache's
  signature, sequence, digest, key and validity checks using trusted time **after**
  the response arrives. Corrupt state is never reset to accept a new catalog.
  Transport errors and certificate failures do not echo the configured URL,
  IP, response body or credential-bearing exception details. The adapter stores
  no provider credentials. Catalog entries remain opaque IDs.
- Failure does not cause fallback, re-enrollment, direct connection or cached
  selection. Explicit offline operations are separate:
  `import_authorized_catalog(envelope, cache, enabled=True, now=trusted_time)`
  accepts the same capped signed bytes via the same cache, and
  `load_authorized_cached_catalog(cache, enabled=True, now=trusted_time)`
  revalidates a previously accepted, unexpired catalog. Neither can bypass
  rollback, signature, expiry or locally required per-ID authorization. Both
  require explicit opt-in. The caller must provide reliable trusted time.
  Missing/corrupt cache stays rejected; key rotation and snapshot/recovery
  remain separate administrative gates.

The test seam is an injectable byte-returning callable receiving the validated
hostname, solely for deterministic tests, not an alternative production plugin
or a means to skip cache verification. Local tests mock DNS, sockets, TLS,
HTTP responses and transport while using real isolated enrolled POSIX caches.
The actual platform TLS network path has not been used against any provider.
Production enrollment, bounded storage behavior, reliable time, Windows cache
support, UI consent/transport integration and independent platform acceptance are
still required; no user/application activation or catalog publishing is claimed.

Run `python -m unittest discover -s tests -p test_emergency_source.py`.
The full emergency module regression is `python -m unittest discover -s tests -p 'test_emergency*.py'`.

## Binding opaque catalog IDs to approved saved local profiles (isolated pilot)

`tapik_bridge.emergency_binding.ProfileBindingPolicy` is a separate **selection
policy**, not provider discovery or an emergency transport. It takes an already
independently enrolled POSIX `CatalogCache`, an authoritative locally saved
profile registry supplied by the embedding app and explicit local revocations.
No catalog entry can supply, modify, download or import a profile, credential or
endpoint. No route, tunnel, process, firewall or network operation is performed.

- A local operator must explicitly approve **one opaque catalog ID → one stable
  local profile UUID** and independently assign its trust classification.
  `approve_binding` requires both feature opt-in and affirmative operator
  approval. A public classification requires an additional explicit opt-in
  each time; a signature does not establish provider authorization. The signed
  entry must currently exist, agree with the operator's classification, not be
  revoked in the signed catalog or supplied current local revocations, and be
  unexpired. A second opaque ID cannot silently alias the same saved profile.
- The registry is the app's own trusted local snapshot, keyed by canonical
  random UUIDv4, with the same stable `id` inside each saved profile. Names,
  endpoints, mutable list indices, and ambiguous duplicate profile identities
  are not accepted as identity. This pilot accepts previously saved Tor TUN or
  WireGuard only, matching the existing Windows Emergency Connect transport
  gate; it checks basic saved-profile shape but does not parse/import the
  configuration or assert endpoint reachability. The complete semantic local
  JSON revision is fingerprinted using a random, process-only HMAC key. Any
  change, including a credential or nested setting, invalidates the approval
  until explicitly reapproved. The fingerprint, local name, configuration,
  addresses and secrets are never emitted or persisted.
- `preview` requires the exact selected catalog ID and saved local profile UUID,
  revalidates the current signed envelope from the durable cache and checks the
  local revision. It returns **only** opaque IDs, fixed protocol/trust labels,
  catalog sequence and a bounded expiry. It is not permission. Every new
  preview, cancellation, changed or removed binding invalidates old previews.
- `authorize_once` consumes the exact in-process dialog instance before making
  any decision, including denial, replay, mismatch or stale state. It requires
  a fresh literal affirmative user confirmation and a freshly supplied exact
  selection, local registry, feature setting, public opt-in and revocation
  snapshot. It rechecks the exact revision and current signed catalog
  signature, expiry, sequence and payload digest after local fingerprinting.
  Any catalog refresh (even a valid higher sequence without revocation) needs
  a new preview. Trust changes need a new local approval. Both trusted wall
  time and monotonic elapsed time bound consent to at most 60 seconds or the
  shorter signed catalog/entry lifetime; checks are repeated after cache wait.
  Concurrent confirmation attempts on the same preview yield at most one
  redacted selection decision. Denial never returns another profile or route.

The current durable cache stores signed metadata only. **Local binding approvals
and pending consent are deliberately process-local**, not inserted into that
signed cache or exposed in logs. Restart loses all local approvals and pending
consent; explicit operator reapproval is required. Windows currently stores a
profile list selected by mutable index, not a verified stable UUID mapping;
this pilot is therefore not connected to that UI. Android uses local UUIDs
but does not use this Python policy; the existing Python cache is POSIX-only.
Future platform integration must create non-reused stable local identities,
protect a separate authenticated approval store and fingerprint key if durable
approvals are desired, and read the actual saved-profile snapshot and current
local revocations under appropriate locks. Do not accept an arbitrary caller-
supplied network profile as a local snapshot.

A successful result is **one metadata selection decision**, not a reusable
credential or authorization to start a tunnel. Cache verification and the policy
lock cover the decision, not subsequent live route activation; before any later
transport start the owning service must atomically revalidate its authoritative
profile/config, current revocation and catalog state, consent consumption,
platform protection and lifecycle gates. The policy makes no production route
startup, pre-connect leak protection, profile-store integration, encryption,
or reachability claim. Catalog signatures do not establish who owns a saved
endpoint or whether transmitting user traffic is safe. No provider contact,
public config import or automatic fallback is introduced.

Local tests:
`python -m unittest discover -s tests -p 'test_emergency_binding.py'`
and full `python -m unittest discover -s tests -p 'test_emergency*.py'`.
Tests use deterministic fixture signing keys, real isolated temporary POSIX
cache directories and synthetic locally saved profile snapshots. Coverage includes
operator/public/user opt-in, revocation and changed signed catalog, invalid
current cache, exact identity/revision, duplicate mapping/alias rejection,
redaction, stale and replayed consent, simultaneous confirmation, refresh
during snapshot and wait-expired consent. No network or live VPN tests run.
