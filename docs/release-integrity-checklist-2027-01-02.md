# Release integrity and acceptance checklist — 2027-01-02

This is a read-only release-audit lane. It does not publish, sign, deploy,
change an updater manifest, clear licensing requirements, or treat a passing
synthetic test as installation evidence.

## Immutable evidence, not a new release

- Public default branch observed: 4856951f2514253c745f08a2930e8055fb8b570e.
  Its downloads/latest.json is still version 1.0.2.
- Integrated development commit under review: 708d6977178c56ae319538ef791a600bd69a7788
  (not the source of the already-built 1.0.7).
- Manual preview 1.0.7: integrated source 179fc9746179dd511b639cef8445408cd0687914,
  package-only commit 62e97ebe64229d56806768cc800c016f57f81e75,
  explicit manual-only request b689114057c20e20c600d899aa51b287ba8b5b4c.
  [Approval request](https://github.com/hackahealth/TapikVPN/blob/b689114057c20e20c600d899aa51b287ba8b5b4c/docs/ATTRIBUTION_INTEROP_PACKAGE_REQUEST.json).
- [Package job](https://github.com/hackahealth/TapikVPN/actions/runs/53167931887/job/164643145871)
  passed immutable-source verification, integrated Python and JS fixtures,
  Android Gradle unit tests, signed assembly, independent signer checks and
  bundle checksum validation. The **inner** consolidated ZIP was reported as
  55,022,024 bytes, SHA-256:
  b2774bea999c1b0159dceaa9ff89fc58ca55f120ae946b8917160ecba4abbd3d.
- [Actions download artifact](https://github.com/hackahealth/TapikVPN/actions/runs/53167931887/artifacts/18413386169)
  ID 18413386169 contains the inner ZIP and its checksum text, and is a
  distinct **wrapper** of 55,029,902 bytes, SHA-256:
  7ad9d90d54f59d56e6757fe2deccce2cb722ecc94686cbffed8cc46a24843745.
  Its expiration is 2027-01-15. Do not give the wrapper digest to the inner ZIP verifier.
- The direct GitHub metadata/log read establishes the recorded run and
  digests; the actual artifact bytes were not downloaded and independently
  rehashed in this audit. Neither digest on its own authorizes release.

## Recipient verification (optional local check)

Use the **independently authenticated** expected version, full commits,
inner digest, Android code, and release public certificate fingerprint from
a reviewed approval and packaging run. Do not derive these expectations
solely from the manifest in an untrusted downloaded ZIP. In particular, a
JSON file cannot approve itself. Require the exact approval commit's sole
parent to be packaging, sole grandparent to be source, and permitted diff
as checked in the actual package workflow. The new verifier only compares
these trusted caller-provided expectations to the ZIP.

For the existing manual 1.0.7 candidate, after authenticating the Actions
download separately and selecting its inner consolidated ZIP:

    python tools/verify_manual_preview.py /path/to/TapikVPN-AttributionInterop-preview-1.0.7.zip \
      --sha256 b2774bea999c1b0159dceaa9ff89fc58ca55f120ae946b8917160ecba4abbd3d \
      --version 1.0.7 \
      --source 179fc9746179dd511b639cef8445408cd0687914 \
      --packaging 62e97ebe64229d56806768cc800c016f57f81e75 \
      --request b689114057c20e20c600d899aa51b287ba8b5b4c \
      --android-code 17 \
      --android-signer 1240587e28f2bf45f1eb87d310c685c0e44d7b104239971966bcdb60dd2fadaf

It checks the expected whole-file hash before and after reading, strict
JSON metadata, the exact six component names/hash/size and checksum list,
manual-only updater fixture agreement, source-only iOS, expected embedded
Python and Chrome versions, nested safe ZIP metadata and forbidden extra
members. It does not extract, execute, install or write anything. Keep the
input immutable during verification. It is intentionally scoped to the
AttributionInterop manual-preview format; it does not accept public releases,
other draft schemas or the Actions outer wrapper. A successful result
explicitly reports android_cryptographic_signature_verified=false and
public_release_cleared=false. CRC/decompression of all arbitrary nested
payloads, APK cryptographic signing/binary version, corresponding source
closure, trust chain and real runtime acceptance are separate checks.
For APK acceptance verify exact bytes with the Android SDK apksigner,
aapt and zipalign under the known approved release certificate; no key
generation or debug-certificate substitution. For iOS there is no IPA.

Run synthetic tests offline:

    python -m unittest tests.test_verify_manual_preview -v

## Current development acceptance (exact 708d697, not 1.0.7)

| Platform or gate | Directly observed check | Still required |
|---|---|---|
| Python/shared/Bridge | [53171030502](https://github.com/hackahealth/TapikVPN/actions/runs/53171030502) PASS | Fresh and upgrade install; visual GUI with owned test account, config retention, service stop/restart and rollback; actual permission/route/account behavior on authorized test systems |
| Windows certificate | [53171030587](https://github.com/hackahealth/TapikVPN/actions/runs/53171030587) PASS | Real client installer, fresh install, upgrade and reboot |
| Windows client | [53171030573](https://github.com/hackahealth/TapikVPN/actions/runs/53171030573) FAIL, all 3 shards | Root cause and exact-final-SHA Windows fixture rerun: connect/disconnect, cleanup, network restoration after failure/restart; no merge bypass |
| Linux client | [53171030509](https://github.com/hackahealth/TapikVPN/actions/runs/53171030509) PASS | Real supported distribution with actual packaged CLI + optional GUI, update and reboot; explicitly include GUI launcher/desktop entry/icons/docs in new versioned stable package |
| Android build and emulator | [53171030525](https://github.com/hackahealth/TapikVPN/actions/runs/53171030525) PASS (build and install API 26, 29, 33) | Exact final signed APK version/code/signer, inventory-to-binary matching, corresponding source and notices for native dependencies; no public APK while legal/source gate is open; actual device fresh & upgrade installation and lifecycle |
| Chrome | [53171030653](https://github.com/hackahealth/TapikVPN/actions/runs/53171030653) PASS | Runtime dependency closure in exact packaged extension, actual authorized deployment/permissions on supported Chrome versions; unpacked extension updates remain manual |
| iOS | Source-only template in 1.0.7 | Not an installation target; no IPA/signing/entitlement/device test proof |
| OTA | Python TSLS signed update pilot opt-in, legacy SHA path; package log confirms old 1.0.2 offline selection/extraction | End-to-end trust provisioning and signed metadata, authenticated key/state recovery, Windows crash/reboot, real package rollback, Android and Chrome adapters; no pilot-to-stable claims |
| Release | No new public release or updater; manual candidate 1.0.7 separate | Scope/version bump, merged final SHA, evidence for all new artifacts, exact licensing review, reproducible packaging and independent readback; explicit reviewed publication authorization |

## Checklist for the next candidate

- [ ] Use integrated SHA after all parallel work and reconcile conflicts.
- [ ] Run failing Windows lane and all affected tests at final SHA. Use
  local tests when valid; only mandatory platform CI where necessary.
- [ ] Complete Android source/license gate before public distribution;
  independent exact native inventory/notice review remains separate.
- [ ] Confirm package content closure, user-level permissions, and safe
  fresh/upgrade/rollback on all supported deployment targets.
- [ ] Assign a new unique candidate version and Android code; do not
  overwrite 1.0.7 or promote it as the later development commit.
- [ ] Approve exact packaging/approval commit and confirm no downloads
  changes in manual-only runner. No hidden publication.
- [ ] Authenticate each actual output checksum and certificate, validate
  component metadata and wrapper/inner hashes independently, record
  successful and skipped/failed tests separately.
- [ ] Explicit independent release clearance and public-update authorization
  before publishing stable metadata; never infer this from a green CI run.

No production release, branch removal, signature action, or platform
network operation is performed by this lane. This document is an audit
checkpoint, not permission to run a release workflow.
