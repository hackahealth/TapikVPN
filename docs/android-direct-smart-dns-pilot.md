# Android standalone Direct Smart DNS — separate Shecan / custom choice (pilot)

**Runtime is disabled.** `DirectSmartDnsPolicy` is an isolated Kotlin profile,
validation, consent and query-selection contract for a future explicit Direct
Smart DNS choice in the Android client. It is separate from both the Tapik
Bridge connection and the existing Bridge Smart DNS per-session option. No
Android UI, VPN service, system DNS setting, app/profile store, routes,
credentials, provider endpoint, APK or release version is changed. The Shecan
label and Custom label are available in the pure provider model, but not
yet presented as a functioning connection option. We did not contact Shecan
or establish availability, access entitlement, DNS authentication or DoT
support. An independently verified, operator-authorized provider and endpoint
must be supplied by the user/administrator.

## What the offline contract enforces

- Explicitly enabled standalone saved-profile UUID, selected provider
  (`SHECAN` or `CUSTOM`, label only), user-supplied **public numeric IPv4**
  DNS endpoint (no default IP, URL, hostname resolution, private/local/
  multicast/other special address), and nonempty explicit application
  package allowlist and domain rules. No broad TLD wildcard or arbitrary
  URL; an exact domain is the default, subdomains only on an explicit
  label-boundary rule. Domain rules are ASCII/IDNA A-labels; names must be
  entered as verified A-labels. Public-suffix-list analysis is not included;
  the operator must choose the actual authorized domains, not broad suffixes.
  IPv6 upstream endpoints are not implemented in this slice.
- Separate, immutable Direct DNS configuration, with explicit provider
  authorization, acknowledgement that the **original public IP remains
  visible** (no VPN, location masking, anonymity or protection of general
  application traffic), and explicit acknowledgement that nonmatching
  ordinary DNS goes to the original underlying network resolver.
- Plain DNS over UDP/TCP 53 requires affirmative plaintext/no authentication
  acknowledgement. Authenticated DoT on 853 requires a separately confirmed
  actual provider capability and validated DNS hostname for standard
  certificate/hostname verification; there is no plain fallback and this
  does not imply Shecan supports DoT. IPv4 address fixture values are examples
  for policy validation, not product defaults.
- The pure query decision takes a future validated question. Only one
  ordinary IN question is considered. Matching A/AAAA selects the exact
  approved provider/transport only. Other matching RR types (including HTTPS/
  SVCB, SRV etc.) are refused, not forwarded to the original resolver. Valid
  nonmatching ordinary DNS uses the original network resolver only, as
  explicitly acknowledged. Invalid or unsupported queries and selected
  provider failure return refusal; no alternative DNS or normal VPN/Bridge
  route is returned. The policy is not a DNS packet parser or forwarder.
- Preflight assumes facts independently obtained by the owning Android
  service, not profile preferences: API 29+, idle status and no active VPN,
  Always-on and lockdown known off, no existing network protection
  requirement, Private DNS **confirmed OFF**, no hotspot sharing, verified
  physical network, provider authorization for the current direct egress
  IP, and exact selected apps known installed. Unknown or conflict denies.
  Consent binds exact profile revision and current physical-network epoch,
  expires within 60 seconds of preview, and is atomically one-shot;
  decline/replay, changed settings/network, and active/unknown protection
  deny. A candidate policy pass is not permission to activate anything.
- `runtimeRefusal()` is unconditionally `RUNTIME_NOT_VERIFIED`; no caller
  setting enables it. On a future direct-mode system restart, a committed
  hold marker or unknown/unreadable marker requires hold/no route rather
  than substitution. No system restart behavior has been changed yet.

## Why this is not yet an active Android DNS-only VPN

The existing `TapikVpnService.kt` is designed around general VPN tunnels:
default IPv4/IPv6 routes and mapped DNS (Bridge/Tor), other protocol tunnels
and shared-proxy optional behavior. The normal app filter's empty selection
can fall back to all apps. Its `onStartCommand` can select the saved normal
profile when Android starts a service without a profile intent, and return
START_STICKY. None of these paths is acceptable for an independent Direct
DNS-only route.

Official Android API contracts:

- [VpnService](https://developer.android.com/reference/android/net/VpnService)
  documents exclusive VPN authorization, revocation of another application
  on authorization change, protected sockets routed outside VPN, and
  Always-on/lockdown APIs (API 29).
- [VpnService.Builder](https://developer.android.com/reference/android/net/VpnService.Builder)
  documents numeric DNS servers, explicit routes, allowed/disallowed apps,
  IPv4/IPv6 family behavior, and one active VPN interface. `addDnsServer`
  alone does not implement split-by-domain DNS.
- [Android VPN guide](https://developer.android.com/develop/connectivity/vpn)
  explains the service lifecycle, VPN authorization and Always-on behavior,
  including blocking non-VPN app traffic.
- [LinkProperties](https://developer.android.com/reference/android/net/LinkProperties)
  describes active Private DNS and strict provider hostname. An inactive
  Private DNS observation is **not** proof the configured mode is OFF:
  opportunistic mode may exist but not be active. No setting rewrite,
  downgrade, bypass, or assumption of OFF is acceptable.
- [Network](https://developer.android.com/reference/android/net/Network)
  documents binding an unconnected TCP/UDP socket to a specific network.

The original device IP is still used for application traffic and direct
DNS. An app's in-app DoH/DoT or custom resolver may not use system DNS at
all, so DNS-only interception cannot promise universal coverage. No
attempt is made to alter such applications or disable Android protections.

## Required integration/acceptance before turning runtime on

1. Add an independent, explicitly named DNS-only profile picker with
   Shecan/Custom labels, provider address supplied by the operator, protocol
   and scope selection, source-IP and plaintext disclosure, cancellation
   and permission flow. Keep profile separate from the existing VPN
   `Profile` and `BridgeSmartDnsChoice`. Show runtime unavailable until
   the service and device acceptance below passes. Never call prepare to
   revoke/replace an existing VPN without a separate deliberate normal-mode
   disconnect; detect active/unknown VPN and policy conflicts, independently
   recheck after consent/permission and before service start. No automatic
   system Private DNS handoff, no Settings DNS write or disabling Private DNS.
2. Design a separate DNS-only local interface, if validated by the OS:
   nonempty exact allowlist of currently installed selected packages only
   (never the all-app fallback), synthetic collision-checked DNS addresses,
   exact DNS-host routes only, no default IPv4/IPv6 route or arbitrary
   packet forwarding. Verify both address-family behaviors on-device;
   unconfigured families may be blocked by Android. The interface's
   VPN configuration is temporary and scoped to these selected apps,
   not a global DNS setting rewrite. Close the interface on explicit stop,
   revoke, loss of authority, network change or failure. Actual user
   impact at shutdown and after Android service/process death must be
   tested and communicated; do not claim fail-closed persistence yet.
3. Implement and test the DNS-specific packet path separately. It must
   intercept only valid UDP **and TCP** DNS on that local synthetic address,
   bound packet/query/response sizes, correlation, source, ID, question,
   class/type/opcode, compression parsing and truncation/TCP handling;
   refuse unsupported or malformed packets. The chosen plain DNS protocol
   may retry truncation via TCP only against the **same** approved endpoint;
   authenticated DoT uses only the explicitly approved IP and validated
   hostname/certificate with no cleartext fallback. For unrelated
   names, use the verified original underlying resolver only after
   explicit nonmatching authorization, never leak matching questions to it.
   No general SOCKS proxy, HTTP relay, TUN forwarding, alternate provider
   lookup or auto-diagnosis. Require real checks of selected-app DNS
   attribution and scope (including in-app DNS, search domains, cache,
   CNAME, HTTPS/SVCB and unavailable RR types); pure policy is not packet
   attribution proof. Unsupported matching RR types remain denied, which
   may make some sites/apps not work; show that limitation rather than
   silently using other DNS.
4. Every upstream UDP, TCP or TLS socket must be protected and bound to
   the exact verified underlying physical network before connect, then
   stop on changed/lost network or revoked authorization. Resolve no
   provider host through the active interceptor; use only explicit approved
   numeric endpoint. Verify the original resolver selection, no loops,
   no selected-name redirection to an unapproved source, no leakage of
   DNS scope when upstream fails, and no unintended change in ordinary
   IPv4/IPv6 traffic. Recheck Private DNS, active/other VPN, Always-on,
   lockdown and protection before any network access; if OFF cannot be
   independently established through supported means, deny.
5. Commit a separate, durable restart-hold marker before entering the
   direct-mode lifecycle, handle permissions/consent one-shot, and deny
   system-started direct activation or fallback to another selected VPN.
   No hotspot sharing (Direct DNS must not inadvertently route other
   devices); no changes to existing Bridge DNS or VPN behavior.
6. Test real Android API 29 and supported newer devices (including current
   API 34/35), IPv4/IPv6/Wi-Fi/mobile/network handover, local DNS
   UDP/TCP, scoped/nonmatching and unsupported RR types, app allowlist,
   DNS provider timeout/bad response, opted-in direct original egress IP,
   consent denial/replay, protection conflicts, Private DNS automatic/
   strict/off and unverified cases, revocation, process death, reboot/
   Always-on and clean stop. Use an authorized isolated fixture resolver
   and packet capture, not unknown public providers. Test a separately
   authorized provider only when identity/capabilities/entitlement are
   established. Until these real tests pass, keep runtime hard-off.

## Test evidence

Seven pure Kotlin/JVM JUnit methods passed using Kotlin compiler 2.0.21,
OpenJDK 21 and JUnit 4.13.2. These exercise provider opt-in, endpoint and
scope validation, explicit plaintext/DoT controls, exact domain matching,
selected A/AAAA decisions, nonmatching resolver and no fallback, unknown
or conflicting network/protection state, one-shot consent, profile/network
changes, concurrent confirmation and immutable profile snapshot. Test
addresses are numeric policy fixtures only; no DNS queries/sockets/provider
contacts were made. There was no Android SDK/emulator in this execution
environment and no APK was built or installed.

With the Android SDK available, the pure policy tests can also run via
`cd android && ./gradlew :app:testDebugUnitTest --tests com.tapik.vpn.DirectSmartDnsPolicyTest`.

## IPv4 UDP TUN engine lab milestone (not enabled)

`DirectDnsPacketEngine.kt` is a pure byte-array proof, independent of Android
classes and the existing Bridge/VPN service. Inputs are a validated Direct DNS
profile, exact synthetic client/DNS IPv4 addresses, the independently observed
original physical network IPv4 DNS endpoint (if available), and network epoch.
No service calls this engine. It must NOT be wired to runtime while
`runtimeRefusal()` is unconditional.

* The packet parser accepts exactly an IPv4 20-byte header, correct total
  length, valid header checksum, positive TTL, no options/fragments or
  reserved fragment flag, exact client/DNS addresses, UDP destination 53,
  positive source port, exact UDP length and **nonzero valid** UDP checksum.
  IPv4 permits a zero UDP checksum, but this pilot deliberately rejects it;
  Android TUN checksum offload/zero-checksum behavior still needs real-device
  testing. IPv6, TCP TUN packets and other protocols explicitly refuse.
* Classic DNS only: <=512 bytes, one uncompressed IN question, standard query
  flags (RD optional), no EDNS or additional query sections, strict bounded
  label parsing. The existing scope policy is called on each parsed question.
  Matching A and AAAA queries go only to the single approved provider. Matching
  other types produce REFUSED, and matching DoT produces SERVFAIL until
  authenticated transport exists. Nonmatching valid questions select only the
  exact original physical resolver; missing resolver produces SERVFAIL.
  A AAAA question is a DNS RR type, not evidence of IPv6 packet support.
* An opaque transaction binds the source UDP port, original question, random
  upstream DNS ID, route, copied endpoint and epoch. The future transport must
  protect and bind a fresh ephemeral socket to the exact verified physical
  Android network before connecting the approved numeric endpoint:53; source,
  port and epoch must come from observed transport facts. The contract states
  a 3-second deadline and <=513 byte read; this engine does not itself open
  sockets or enforce the timed read. A real transport must enforce those limits
  and serial/unique transaction ownership before integration. Endpoint or query
  bytes exposed to a transport are defensive copies.
* Responses must use the exact upstream ID and unchanged question (including
  case), standard response header/echoed RD, exact observed endpoint/port, and
  valid structure. The bounded answer parser supports only IN A, AAAA,
  NS, CNAME, PTR and SOA RRs, with backward compression pointers constrained to
  previously parsed label boundaries, no trailing data, <=64 records total.
  This is structural validation, not DNSSEC or trust verification of plaintext
  resolver content, and not all DNS RR types. Classic NXDOMAIN responses can
  pass. Truncated responses require TCP and therefore deliberately produce
  SERVFAIL in this milestone; the engine never silently resends elsewhere.
  Transport failure, mismatch/unsupported records and truncation generate a
  checksummed downstream SERVFAIL; cancellation/epoch changes/repeated response
  consume the transaction without a packet. One terminal packet at most under
  concurrent response/failure. Original downstream DNS ID/port are restored.
* Name scope applies to each actual DNS question; it does not transparently
  extend to CNAME targets, later related queries, app-controlled DoH or
  arbitrary IP traffic. No guarantee of provider-specific behavior.

Run the two pure JVM suites `DirectSmartDnsPolicyTest` and
`DirectDnsPacketEngineTest` under JUnit; the latter covers matched A/AAAA,
unmatched exact original resolver, missing/unsupported transport, valid
checksummed reply (independent fixture checksum), spoofed ID/question/source,
wrong endpoint/port, malformed IP/UDP/DNS, fragments, TCP refusal, TC refusal,
compression validation, negative result, replay/network epoch changes,
concurrent one-shot completion, and 2,000 deterministic malformed inputs.
No real DNS server or socket is contacted.

**Still blocking activation:** complete UDP *and* TCP DNS (including
truncation retry only to the same authorized endpoint, TCP framing, deadlines,
EDNS/real Android DNS behavior and IPv6 packet handling or verified safe
noninterception); implement and test protected physical-network sockets,
route/app selection and lifecycle cancellation in a separate candidate;
independently verify Private DNS OFF and no overlapping/Always-on/lockdown
VPN or sharing; test original-IP visibility/no general traffic routing and
no DNS leaks or automatic fallback with authorized fixture captures across
Android devices/networks. No Android SDK/device verification was performed
for these JVM tests. No change to VpnService, Android settings or routing.

## Protected UDP/TCP upstream transport lab milestone (not enabled)

The separate `DirectDnsTransport` supplies a real bounded upstream transport to
the classic UDP packet engine, **without activating Android VPN or Direct DNS**.
The production `run()` entry accepts only a one-shot transaction created by the
engine; it derives the numeric IPv4 address and fixed DNS port 53 from that
transaction. No URL/hostname resolution, alternate endpoints, proxy, socket
pool, external provider discovery or settings changes are implemented.

* A newly opened, unconnected nonblocking datagram channel is protected and
  explicitly bound to the verified physical network before connecting. A
  connected socket restricts the actual source; the engine independently
  verifies its observed source address/port, upstream random ID and unchanged
  question. The transport never retries a malformed/forged/oversized/non-TC UDP
  response, timeout or error over TCP. No retry uses a different resolver.
* Only a valid ordinary UDP TC response (matching exact configured resolver,
  ID, flags and question, <=512 bytes) allows one fresh TCP connection to the
  **same** endpoint. The TCP socket also undergoes protect then physical
  network bind before connect. Send the exact two-byte DNS length plus question
  and reassemble a two-byte response length and exact response payload across
  partial reads. Lengths outside 12..512 and early EOF fail explicitly;
  TCP still undergoes the engine's source/ID/question/record validation,
  and a further TC is a failure. The classic downstream UDP response is
  limited to 512 bytes; large legitimate TCP responses fail rather than
  silently truncate or leak elsewhere. This updates the preceding milestone:
  TC now permits same-resolver upstream retry through this isolated transport,
  not downstream TCP packet support.
* A single monotonic 3-second budget spans UDP, TCP retry, connect, send, read
  and preparation. Nonblocking selector waits are sliced to <=50 ms to check
  cancellation, current epoch and remaining time. Cancellation and network
  change prevent a returned downstream packet; an ordinary failure yields
  SERVFAIL only while the same epoch is current. Both socket types close on
  completion/error/cancellation, and a transaction admits at most one transport
  run. Trusted protect/bind and epoch callbacks must themselves be prompt:
  elapsed time is checked before and after them, but this does not asynchronously
  interrupt a stalled native platform callback.
* `AndroidDirectDnsBinding` is an intentionally uninstantiated adapter using
  Android `VpnService.protect(DatagramSocket/Socket)`, then
  `Network.bindSocket(DatagramSocket/Socket)` on unconnected sockets. Its
  network must be proved physical by a future owning service, and its epoch
  callback must invalidate immediately on network/revoke/protection/Private
  DNS/Always-on/lockdown changes. Android SDK/device build or actual protected
  binding was not available in this local lab. The candidate remains blocked
  pending Android compilation/instrumentation and device routing proof; no
  native method behavior is assumed from JVM tests.

The transport JVM fixture opens a synthetic server only at 127.0.0.1 on an
ephemeral UDP/TCP port; the same nonblocking exchange core is exercised with an
explicit fixture binding, with no production endpoint override. The fixture
checks protection-before-bind on unconnected sockets, actual UDP and TCP
framing, a split TCP reply, no TCP after forged TC or non-TC, oversize and
incomplete frames, timeout budget shared across protocols, no socket data
sent after protect/bind refusal, TCP binding refusal after valid TC,
cancellation and epoch change. The production entry-point regression exercises
a binding that refuses before connect; the public-IP value in its profile is
a noncontacted policy fixture. No external provider is contacted.

Remaining activation gates: downstream IPv4 TCP TUN and IPv6/EDNS behavior,
real app-selection/routing and protected physical socket acceptance,
verified lifecycle/Private DNS/Always-on/lockdown/no fallback/no general
traffic claims. The lab's plaintext/upstream transport neither implements
authenticated DoT nor grants automatic permission to use Shecan or any other
provider. `runtimeRefusal()` stays unconditional and no VpnService, version or
packaging behavior is changed.
