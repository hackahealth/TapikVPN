# Direct Smart DNS: scoped standalone application mode (candidate)

**No Bridge server is used. Not a VPN or whole-device DNS setting.**
`tapik_bridge.direct_smartdns_proxy.DirectSmartDNSProxy` is a functional
standalone application listener, now selectable manually in the Windows desktop
candidate, but never automatically started or wired to OS networking. Existing
legacy HEAD and Android modes are unchanged. No third-party provider or public destination has been
contacted in tests.

## Configuration and lifecycle contract

Use the existing DirectSmartDNS configuration with the operator's specifically
authorized provider endpoint and domain allowlist. Its direct-device/source-IP
entitlement and source-IP visibility acknowledgement remain mandatory.
Provider configuration alone is not proof of entitlement. DNS over configured
UDP/TCP DNS port 53 is not cryptographically authenticated. The application
retains responsibility for its end-to-end TLS certificate and hostname
verification.

The host application must:

1. Create an authorized DirectSmartDNS instance from its local configuration.
2. Provide one authoritative live `state()` callback returning
   `DirectAccessState`; all VPN-active/connecting/disconnecting,
   Kill Switch and leak-protection fields must explicitly be false and both
   direct consent and provider entitlement explicitly true. Include OS recovery
   files, manager failure or unavailable status as unknown/denied, not false.
3. Share a transition `asyncio.Lock` and the same event loop with every
   relevant direct/VPN/protection transition. Before changing network state,
   revoking access, switching profile, starting any other mode, or exiting,
   call and await `proxy.stop()`. No external manager may bypass this contract.
4. After a separate fresh manual per-session confirmation, call
   `await proxy.start(confirmed=True)`. The returned endpoint contains a
   dynamically assigned IPv4 loopback address/port and random short-lived
   RFC 1929 username/password. Present these only to the local operator or
   selected application; do not write them to disk, logs or telemetry.
   The endpoint object intentionally redacts credentials in its representation.
5. Configure intended applications manually for SOCKS5 username/password with
   **remote hostname** mode. Do not change OS proxy, DNS, routing, firewall or
   TUN settings. Some browsers do not support authenticated SOCKS5 directly;
   they are not claimed compatible. Other applications and traffic keep their
   existing path. When the endpoint becomes absent, readiness ends.

The listener only accepts authenticated SOCKS5 CONNECT with a public ASCII
multilabel **approved DNS name**, TCP 443. No numeric literal, UDP, BIND, 80,
DNS transport proxy, arbitrary destination port, unapproved names, local/
special name, unknown protocol or transparent fallback. It revalidates all DNS
answers and dials one selected public unicast numeric IP with AI_NUMERICHOST
(no system/destination DNS, no NAT64/transition/private address, no second
provider or direct alternate route). The actual server socket is opened
before SOCKS success; no application bytes enter it until a bounded, initial
TLS ClientHello with exactly matching plaintext SNI passes validation. Initial
ECH is deliberately denied because actual name is not visible.
The original bytes are forwarded unchanged, then TLS stays opaque end-to-end.
This is not a TLS interception or an application-layer filter: application
certificate validation, later protocol behavior, coalescing and encrypted
HTTP content cannot be independently verified by the proxy.

State/permission is checked before and after resolver and dial, before initial
TLS and each relay write, and while idle via a bounded periodic monitor.
Stop/revocation closes the listener and aborts active streams. The shared lock
and **awaited pre-transition stop** are the primary safeguards. Polling cannot
make arbitrary uncoordinated OS changes atomic or guarantee no packets already
in flight; do not market it as a kill switch or automatic system protection.
A local process that learns the per-session credentials can use the proxy;
RFC 1929 credentials are unencrypted over loopback and not OS process identity.
No automatic credential persistence, fallback, provider discovery, system
network changes or external service setup is included.

## Acceptance status

Portable regression:
`python -m unittest discover -s tests -p 'test_direct_smartdns_proxy.py' -v`.

Synthetic tests exercise real local SOCKS negotiation, authenticated loopback,
fake DNS mapping from a public numeric answer to a local server fixture,
actual TLS SNI and application certificate verification, zero bytes forwarded
for wrong SNI or plaintext, unsupported methods/ports/scopes, no fallback,
credentials lifecycle, lock contention, state revocation during DNS/dial and
during idle tunnel, and abort on listener shutdown. Tests never use an
external DNS resolver or external site. Actual Windows UI/OS-manager validation, external transition coverage,
browser/client compatibility and operator provider/entitlement validation
remain separate acceptance gates.

## Windows manual app-mode integration (development candidate)

The desktop profile editor now has two separate direct entries:
`Direct Smart DNS (local SOCKS app proxy)` and the existing
`Direct Smart DNS (HTTPS test only)`. The provider label is display metadata,
not a discovered or automatically selected service; scope and approved public
resolver addresses are still supplied by the operator. Saved HEAD-test profiles
retain their original behavior, and ordinary/Bridge SmartDNS/named Bridge
profiles retain their separate route paths.

Select the app-mode profile and press Connect; review the per-attempt consent.
The Windows app reserves its local networking actions, holds its existing
recovery lock for the worker lifetime and starts the proxy only after both the
application state and read-only Windows snapshot pass. The proxy is not enabled
during diagnostics, updates, active/recovering VPN or protection, or missing/
unknown observable state. Read-only PowerShell snapshots run off the proxy
event loop; their result expires after 5.5 seconds and is refreshed continuously.
A snapshot can itself take up to five seconds; neither it nor the periodic
monitor proves atomic safety against uncoordinated third-party OS transitions.
Local application ownership and cancellation are checked on every relay.
Profile switching, normal/automatic/emergency connects, diagnostics and network
recovery are refused while reserved; requesting a conflicting settings/recovery
action cancels the session and requires a retry after it drains.

After readiness the UI shows the local port, and a separate **Show temporary
credentials** button reveals authentication locally. No default clipboard,
file or log output contains them. Use a compatible SOCKS5 application with
remote hostname mode and normal certificate validation. The connection button
or popup Stop cancels all streams, closes the listener and drains the worker
(including pending OS snapshot) before releasing the reservation. Window
exit follows the same drained path, without restoring or changing OS network
settings. A session is limited to 30 minutes and always needs fresh consent.

Portable tests: `python -m unittest discover -s tests -p 'test_windows_direct_proxy_session.py' -v`.
They use real loopback listener lifecycle plus actual GUI action bodies
executed without loading Tk or mutating Windows. They verify stale consent,
unknown state, local activity, snapshot expiry and revocation, authentication
entrypoint, stop/drain, and refusal of normal VPN startup. Actual Windows
desktop rendering, full OS transition behavior and real provider/application
acceptance remain unverified.


## Optional authenticated HTTP CONNECT companion (local browser candidate)

For a caller that can provide the same authoritative state, entitlement and
transition lock as above, request the optional companion explicitly in the same
fresh confirmed application session:

```python
socks_endpoint = await proxy.start(confirmed=True, http_connect=True)
http_endpoint = proxy.http_endpoint  # loopback host, transient port and per-session Basic credentials
# Supply only to the authorized application; never print/persist the credentials.
# Before transitions, disconnect or shutdown:
await proxy.stop()
```

The default `http_connect=False` continues to expose only the existing SOCKS5
listener. The optional HTTP listener binds IPv4 loopback only, port 0, and has
its own random username/password distinct from the SOCKS credentials. Both
listeners share the same scoped DirectSmartDNS engine, state/entitlement checks,
transition lock, resolver, one vetted numeric dial, total client limit and stream
watchdog. They are started and drained together; stop/revocation clears both
endpoints and aborts both listeners/streams, including a partially started
companion. The caller must treat absent/stopped companion state as unavailable,
never substitute a default route or an old endpoint.

The parser accepts only HTTP/1.1 `CONNECT public-name:443` with a matching,
single Host header and authenticated Basic Proxy-Authorization. The bounded
header (8 KiB, 24 fields, 2 KiB per line) accepts only a small allowlist of
harmless CONNECT headers; all headers and credentials are consumed locally,
never sent to the destination. Malformed requests, ambiguous/duplicate fields,
body framing, upgrades, literal IPs, other ports, non-CONNECT methods and
unapproved names are refused before provider lookup or dial. Wrong/missing
credentials produce a local 407 Basic challenge without echoing input. A
successful local 200 CONNECT response permits only the existing bounded
initial ClientHello/SNI validation and opaque TLS stream. No HTTP forwarding,
UDP, origin request construction, proxy chaining, ECH bypass, TLS termination,
certificate substitution or insecure retry is introduced. Application
certificate/hostname validation still applies, and encrypted application content
or later connection coalescing is not independently inspected.

### Chrome/manual application setup and acceptance boundaries

For an explicitly authorized local Chrome profile or extension that supports
HTTP proxy authentication, enter the current `127.0.0.1` companion port as an
HTTP proxy, and supply that session's Basic credentials only to its loopback
authentication challenge. This is a manual, per-application setup contract,
**not a shipped Chrome activation, OS proxy/DNS change, or demonstrated browser
integration**. Do not use Chrome's system proxy settings as a substitute or
allow direct/alternate proxy fallback on companion failure; a caller must
verify the selected application's proxy scope and fail-closed behavior.
Do not store credentials in profile files, URLs, logs, screenshots or browser
persistent storage. A local process that obtains the credentials can use only
the scoped listener; Basic authentication is unencrypted on loopback and is
not OS process identity. The direct source IP remains visible to the provider
and destination; provider access and browser compatibility must be verified
separately. Browsers may send ECH/GREASE, non-approved third-party origins,
additional unsupported headers or non-443 requests, which can be refused;
do not claim unrestricted Chrome browsing or silently change browser security
settings. No real browser/Smart DNS provider/network target was tested.

Local companion verification:
`python -m unittest discover -s tests -p 'test_direct_http_connect.py' -v`.
The distinct synthetic fixtures cover Basic challenge/incorrect credentials,
malformed or ambiguous headers, non-443/IP/URI/plain HTTP/unapproved names,
bounded headers, no provider lookup on rejection, shared client cap, stop and
credential rotation, failed/racing companion startup, unknown state, lock
contention, mixed DNS answers and one numeric dial without fallback. Real
loopback TLS fixtures confirm original SNI and application certificate validation,
unchanged encrypted byte stream, zero bytes delivered for wrong SNI/plaintext,
and revocation aborting both local protocols. Actual browser/Windows production
lifecycle, OS-state coordination and provider authorization remain separate
acceptance gates.
