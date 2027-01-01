# Attribution & Interoperability candidate 1.0.7 (Android code 17)

This is a separate **manual-test artifact**, not a public-release feed. Source application versions stay unchanged in Git. The runner overlays versions only on its ephemeral checkout. Source of truth: 179fc9746179dd511b639cef8445408cd0687914, with full integrated regression as a mandatory package-run preflight. No `downloads/` writes, no repository release, no main deployment. The previous preview used 1.0.6/16, so this candidate uses 1.0.7/17.

The controller first reviews the integrated source and this packaging-only commit. Only then create the dedicated `preview/attribution-interop-rc-jan01` branch at the packaging SHA and add a single file `docs/ATTRIBUTION_INTEROP_PACKAGE_REQUEST.json` in one commit, containing:

```json
{
  "source":"179fc9746179dd511b639cef8445408cd0687914",
  "candidate":"1.0.7",
  "android_version_code":17,
  "approved_for":"manual-test-artifact-only",
  "packaging_sha":"<exact packaging-only commit>"
}
```

The restricted workflow starts only on that file path on this exact preview branch; do not add the request to any other branch or rerun a previous rejected candidate. The builder checks the request commit, its exact single parent and immutable source grandparent. The diff between those three commits must be strictly limited to the approval file and four packaging source files. The runner has read-only repository permissions and does not persist checkout Git credentials.

Before any overlay or signing, the same runner verifies the exact request, runs all discoverable Python unittest tests (including packaging tests, verbose skip reasons), Chrome Node unit tests (`npm test --prefix chrome-extension`) and Worker mock tests (`node --test deploy/cloudflare-worker/test/worker.test.mjs`). No browser Playwright or live provider tests are implied. The Android Gradle unit-test suite is mandatory before signed assembly. Any nonzero result fails the same isolated run; no artifact is emitted.

Requirements: GitHub ubuntu runner, Java 17, Android SDK 35/build-tools 35.0.0/NDK 27.2.12479018, pinned hev and OpenVPN sources, Gradle wrapper, existing TAPIK release keystore/alias/password configured in repository secrets, Python 3.12, the existing requirements.txt and qrcode==8.* (same as CI). No signer material is copied or extracted. Missing signer fails; no temporary or debug key substitution. APK independently verified against the certificate digest of released 1.0.2, exactly one signer, v1/v2/v3 all true, alignment, application ID and metadata version. APK hash and all ZIP hashes appear in the isolated bundle manifest. `preview-updater-manifest.json` is an offline compatibility fixture, not `downloads/latest.json`. Package all five components plus separately identified iOS source-only ZIP. Verify embedded project copyright/third-party notices before and after building Android; no IPA or field claims. Bridge, Windows, Linux and Android include service-routing support; Chrome uses its verified local companion capability contract; installed browser acceptance is pending. Include all Chrome runtime modules and verify manifest, HTML assets and local import closure plus all required Python runtime modules, verify reproducibility of component ZIPs and legacy extraction against released 1.0.2.

The expected output is an Actions artifact named `TapikVPN-AttributionInterop-preview-1.0.7`, containing the consolidated ZIP and checksum. It is not a release download until the action completes, the hashes and integrity are verified and authorized by the controller. Actual provider/field validation remains open. No installation or deployment follows automatically.

## Scope and field limits

Bridge Quick Start and local OpenVPN/subscription intake can preview and stage operator-owned candidate configuration files. They do not automatically start or activate an OpenVPN or V2Ray daemon, query live providers, or change host networking. Isolated sidecar registration and account grants remain explicit. UDP is tightly scoped to authorized direct hostname-bound cases; arbitrary/raw-IP QUIC and UDP on TCP-only providers are not promised. Actual third-party provider, installed Chrome/Android, classic daemons and visual field acceptance remain pending.
