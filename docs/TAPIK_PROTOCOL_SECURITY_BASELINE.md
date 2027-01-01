# Tapik Bridge protocol security baseline — Rev06 laboratory

Source under test: `3c3fb81563e019dec3a499ccb854d2d697b5383b`.
All connections are authorized synthetic test fixtures on loopback with
ephemeral certificates, synthetic accounts and an isolated echo target.
No production addresses, captured packets, external scanning, external
resolvers, provider connections or production credentials are used. This
is a defensive regression baseline, not a claim of indistinguishability,
censorship bypass or field performance.

## Reproduction and observed results

`python -m unittest discover -s tests -p test_protocol_security_baseline.py -v`

Environment: CPython 3.12.16, OpenSSL 3.5.10, ECH API/feature flag absent.
Nine focused tests and 34 existing Bridge regressions passed. TLS rejection
may produce an expected asyncio server handshake-reset diagnostic.

| Area | Observed laboratory outcome |
| --- | --- |
| TLS | Server/client minimum TLS 1.2; actual TLS 1.2 and 1.3 success |
| Old TLS | 1.1 cannot establish a connection (runtime or server rejection) |
| ALPN | HTTP/1.1 selected; h2-only offer has no selected protocol |
| CA/hostname | Valid fixture certificate/hostname accepted; wrong hostname rejected |
| Pin | First-use pin written; mismatched previously stored pin rejected |
| Tapik authentication | Missing/malformed, wrong password, unknown account, expired or replayed synthetic token and missing upgrade key do not establish relay |
| Authorized Tapik | Legitimate legacy and multiplexed TLS/WebSocket TCP echo work in the fixture |
| Default HTTP | Ordinary GET to the no-fallback test Bridge responds 404, no relay |
| Optional standard inbounds | VLESS/Trojan WebSocket path may upgrade before its separate auth, invalid standard auth rejects; disabling those protocols removes the upgrade path; HTTPS proxy challenges with 407; plaintext SOCKS fixture rejects invalid auth |
| Timeout | Idle TLS HTTP-header wait closes at the shortened fixture deadline; no relay |
| Plain inner compatibility | Explicit loopback plaintext inner link permits ordinary valid login; fixture password not printed in checked log |
| Log boundary | Checked default authentication logs do not contain the synthetic password or authentication tokens |

The TLS minimum is asserted separately from the old-version connection
failure because local OpenSSL may itself refuse outdated protocols before the
server can evaluate the handshake. The configured production header timeout
was **not** shortened; only this test's fixture deadline was scaled down.

### Ordinary HTTPS comparison (coarse, local only)

The comparison server uses exactly the same fixture TLS context. One
ordinary HTTPS GET returned a small fixed synthetic response (<256 B) and
one authenticated Tapik ping returned logical JSON metadata (256–1024 B).
Both measured under 100 ms on this isolated loopback run. These are coarse
**application-level** response size/elapsed bins, not ciphertext record
lengths, network packet traces, fingerprint scores, performance thresholds
or detection accuracy. They are not comparable workloads. Any ordinary HTTPS
server may differ in response behavior; sharing a TLS context does not
make the two application protocols indistinguishable. A real network may
still expose destination IP, visible ClientHello fields and timing/volume.
The optional standard WebSocket path's unauthenticated upgrade is a
separate protocol handshake, not successful Tapik or standard relay auth.

## Outstanding defensive hardening boundaries

These refer to Rev06 code, not later branches. Track fixes separately so
this baseline does not collide with server hardening work.

- The default decoy has no fallback. If a fallback is configured, the raw
  request is forwarded to that destination. An operator must use only a
  trusted authorized fallback; sanitizing Tapik authentication headers/cookies
  before forwarding and validating fallback destination policy are separate
  requirements.
- Forwarded client-IP headers currently influence the standard-protocol
  session/device identity. Trust them only from explicitly configured,
  authenticated or verified reverse-proxy ingress; otherwise use the actual
  peer. Add regression tests for limits and logging after the fix.
- Replay protection is observed within one running Bridge instance. The
  nonce cache is in memory; restart durability and bounded replay state
  remain separate acceptance requirements.
- TLS off or optional plain SOCKS/HTTP ports are intended only on an
  intentionally trusted inner link, managed loopback, or an authenticated
  encrypted outer transport. The plaintext compatibility fixture does not
  prove that public plaintext exposure is automatically prevented. Public
  deployment must terminate verified TLS, explicitly restrict inner listeners
  by bind/firewall policy, and preserve authentication protections.
- The self-signed mode pins a certificate on first use; verify that first
  fingerprint over an independent trusted channel. A CA-signed domain
  profile validates hostname and certificate chain. A changed pin is rejected;
  do not introduce an insecure fallback to retain connectivity.

## ECH, DoH and transport capability (official references)

- [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849.html) describes ECH as
  protection of inner ClientHello information. [RFC 9848](https://www.rfc-editor.org/info/rfc9848/)
  specifies discovery of its configuration via DNS service bindings.
  ECH requires compatible authenticated peers and configuration; it does
  not conceal IP or all traffic metadata.
- [CPython 3.12 SSL API](https://docs.python.org/3.12/library/ssl.html) supports
  the TLS version/ALPN and certificate checks exercised above. This exact
  runtime has no ECH API. [CPython 3.16 development documentation](https://docs.python.org/3.16/whatsnew/3.16.html)
  describes new ECH support with OpenSSL 4.0+, which is not proof of
  availability on deployed Python 3.10+ clients or Android. Native Tapik
  code here has no ECH negotiation; feature-detect and test against
  authenticated endpoints before claiming support.
- [sing-box v1.12.25 tagged TLS documentation](https://github.com/SagerNet/sing-box/blob/v1.12.25/docs/configuration/shared/tls.md)
  lists ECH settings and TLS options for its own supported transport
  paths. It does not prove a particular installed binary, Android native
  library, or Tapik Python WebSocket connection supports ECH. Its own docs
  also caution against equating TLS emulation with browser identity.
- [RFC 8484](https://www.rfc-editor.org/info/rfc8484/) specifies DoH. TLS
  verification protects DNS queries to a trusted DoH resolver; application
  traffic and visible network endpoints are separate. Tapik has a Bridge DoH
  resolver option; scoped Smart DNS over UDP/TCP port 53 remains unencrypted.
  Changing a DNS resolver does not enable ECH or alter native Tapik TLS
  transport, and existing DNS/route authorization and fail-closed rules
  continue to apply.

Next security work: trusted ingress/fallback boundary, complete authenticated
session replay lifecycle, bounded resource/timeout handling and independently
verified transport capability on each supported platform. This document
makes no recommendation to mimic a third-party service, evade inspection,
disable certificate checks or change production public ports.

### Rev07 integration note

The opt-in trusted-edge gate is integrated separately (see
[trusted-edge.md](trusted-edge.md)); it ignores spoofed direct forwarding
metadata, requires actual peer + edge secret before protected native HMAC
login, and refuses protected fallback/standard proxy routing. The baseline
measurements above remain Rev06 observations. Ordinary legacy fallback still
requires an operator-owned destination and separate credential-handling review;
no general indistinguishability or live edge deployment is established.
