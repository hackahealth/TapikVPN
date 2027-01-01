# Rev07 development validation request

Exact integrated source: `26982524e52655bd67f9c6ec5401d38776e843d1`,
tree `1e56d8450ba5a17d47aaf804c2213b8db9369784`. Six approved development
branches are integrated. This child changes only workflow validation coverage
and this record, **not source version, public release/download manifests,
main, deployed systems or provider configuration**.

## Observed local regression on the exact source

| Suite | Result |
| --- | --- |
| Python unittest discovery | 733 run: 711 passed, 22 skipped, 0 errors/failures |
| Chrome Node policies | 48/48 passed |
| Cloudflare Worker Node contracts | 5/5 passed |

The Python run includes five Android static ingress contracts; the Android
branch's separate 33 pure Kotlin policy fixtures were reported passed before
its executor reset, not a full Gradle/device run. The 22 local skips include
missing display/CustomTkinter, privileged Linux/Windows and platform-specific
smokes, unavailable pinned sing-box, and missing optional QR reference package.
These are not counted as passes.

## CI requested once on this dedicated validation child

Keep ordinary Python integration, actual Chrome Chromium browser, Linux
service/GUI, Windows tunnel/certificate/real CustomTkinter GUI, and Android
Gradle + emulator tests. Run the Worker offline contract tests in the existing
Chrome Node job. CI is pending at commit creation; update the validation
record only with actual workflow outcomes for the exact commit.

The Android APK generated on this validation ref is a disposable test
artifact signed with a fresh ephemeral CI-only identity. It is not signed
with the production updater identity; the validation ref cannot commit or
publish release assets. Do not install it as an update over a production
release. Existing production workflow signing and release rules remain
unchanged outside validation refs.

## Runtime boundaries

No actual Android device, Windows host, provider (including Shecan), live
Cloudflare Worker/CDN, managed pluggable transport service, production
certificate/firewall or deployed Bridge has been accepted by the local tests.
Android alternate-ingress TLS proves the actual TLS peer, not independently
attested backend identity. Managed PT and independent pre-auth selector are
development foundations; no automatic external discovery/fallback or public
provider activation is claimed. See [new-bridge-security-checklist.md](new-bridge-security-checklist.md).
The old server was reported blocked, not compromised. A fresh instance should
use fresh credentials and TLS material as normal new-install hygiene; there
is no verified compromise or requested old-host remediation.

**Development validation only. No version bump, customer installation,
public release, or production deployment is authorized by this record.**
