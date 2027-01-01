# Android target diagnostics foundation (#29)

This Kotlin/JVM module adds a separate, consent-gated single endpoint engine; it does
not modify the existing Android network doctor, route chooser, saved profiles, VPN
service, DNS, or access policy. It is **not yet a user-visible Android screen**.
Wire it into a foreground UI only after preview, explicit consent, lifecycle
cancellation and Android provider/device validation are complete.

- `TargetDiagnostics.site(origin)` accepts one public domain/origin, HTTP or HTTPS
  (HTTPS default), with no custom port, path, query, fragment, credentials or literal IP.
- `TargetDiagnostics.config(host, port, tls)` accepts one public bare domain or
  public IPv4 literal and explicit TCP port. IPv6 answers from DNS are supported
  conservatively; IPv6 literal input is deliberately not supported here.
- `TargetDiagnostics.preview(request)` or `run(request)` without `consent=true`
  performs no DNS/connection work. The caller must authorize an individual
  endpoint before using `run(request, consent=true)`. Do not use it for public
  feed ingestion, arbitrary scanning, scheduled probes or automatic VPN selection.
- One bounded system DNS request and one pinned public address; mixed
  private/special-use answers or excessive results fail closed. The total budget
  is 1–20 seconds (15 default), DNS is capped at five seconds, and a shared
  one-worker resolver has no backlog. An OS DNS implementation may continue
  working after cancellation; its eventual answer cannot cause a later connection.
- One TCP connection; optional TLS uses the platform default trust and HTTPS
  endpoint identification. No insecure TLS retries or native bridge TOFU/pinning.
  The TLS handshake is a transport observation, not bridge authentication.
- Site mode sends only a root HEAD request and reads at most 512 status-line bytes.
  No body, cross-origin redirect, additional target, credentials or application
  data. Config mode sends no HTTP/application request.
- A socket watchdog closes the socket on cancellation or budget expiry, including
  a blocking write or handshake. The call reports cancellation distinctly; other
  stages not reached remain not measured.
- Fixed enum evidence, durations and numeric HTTP status form the redacted report.
  Hostname, address, port, profile, credentials, response bytes and exception
  text are never included. Request's string representation is redacted. Normal
  DNS/network infrastructure can still observe the explicitly chosen target.
- An HTTP response is evidence, including redirect/error responses; it does not
  prove a successful page load or establish filtering. Cause is not determined;
  authenticated tunnel, application quality and packet loss are not measured.
- `TargetProbeLease` provides a process-local one-probe lease for future UI
  integration. It is not attached to the existing UI or network service yet.

Original implementation inspired by the already implemented Python Site/Config
workflow and FilterNet v3.1 (MIT, Aiden Azad); no upstream source copied.

## Validation

The pure Kotlin engine and 11 JUnit fixtures were compiled/run locally with Kotlin
2.0.21/JVM against injected synthetic DNS/socket operations, with no live target
probe. The test suite exercises explicit consent, public input validation, mixed
DNS rejection, pinned connection, certificate-error classification, HTTP
status observations, literal endpoint, cancellation, cleanup, redaction and
single-probe lease. Run in the Android project with:

```sh
./gradlew :app:testDebugUnitTest --tests com.tapik.vpn.TargetDiagnosticsTest
```

Android Gradle/device execution, a user-visible Activity, provider verification
of platform TLS/socket behavior, profile UI selection, and historical reports
remain distinct acceptance work. No actual Android endpoint reachability,
VPN authentication, release or production-network acceptance is claimed.
