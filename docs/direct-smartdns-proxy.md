# Direct Smart DNS: scoped standalone application mode (candidate)

**No Bridge server is used. Not a VPN or whole-device DNS setting.**
`tapik_bridge.direct_smartdns_proxy.DirectSmartDNSProxy` is a functional
standalone application listener, but is not automatically started or wired to
the Windows graphical client or OS networking. Existing desktop and Android
modes are unchanged. No third-party provider or public destination has been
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
external DNS resolver or external site. Windows production integration,
authoritative OS manager/transition coverage, browser/client compatibility
and operator provider/entitlement validation remain separate acceptance gates.
