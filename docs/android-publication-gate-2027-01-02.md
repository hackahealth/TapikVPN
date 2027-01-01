# Android public publication gate — 2027-01-02

Status: **NOT CLEARED**. Audited base `f6626d7703d34102ff7d497222ba8921569f9c41`, main download manifest still 1.0.2. No new APK released.

## Why the gate is needed

The previous normal workflow skipped only the exact integrated-development branch; a different feature branch could use the release key, upload its APK, and on a version bump commit release files. The packager's attribution check intentionally verifies only the root MIT/THIRD_PARTY copies. A synthetic unsigned ZIP containing fake AndroidManifest.xml and the two matching attribution files passed that check; it is not sufficient release evidence.

Ordinary push and manual validation now use disposable signing and keep the APK in the ephemeral runner through emulator checks. Graph-only checkpoint remains separate. Publication is a different explicit dispatch path; the actual staged APK is checked before upload, and the exact new APK is checked again before committing a version increase. No ordinary push can publish a new Android package through this workflow.

## Review and preparation (open)

1. Verify the reviewed source tree and source commit. Acquire and stage all 268 known inputs from the pinned source candidate procedure. Retain exact complete corresponding-source/build material, including generated inputs, ABI/link reports and original upstream full licenses/notices as required. A candidate archive with public_release_clearance=false is not sufficient. Independently review applicable license/combined-work scope. Preserve the original MIT attribution.
2. Build in a private authorized environment from that exact source and capture exact resolved releaseRuntimeClasspath graph, checksums, native build toolchain, HEV gitlinks, OpenVPN input archive hashes and per-ABI linker/ELF evidence. Compare final APK DEX/native/asset inventory against actual inputs. Embed a deterministic full component notices index at `assets/notices/components/manifest.json`, together with the component notices that the index references. Verify all full license/notice material, not just its index hash. Confirm corresponding-source archive against the actual final APK.
3. Verify Android package id, monotonic versionCode and versionName, APK SHA-256, signer fingerprint, signature v1/v2/v3, and real installation/upgrade on supported devices. Preserve existing historical APK bytes, configuration and user data. Provision the approved source archive at a stable public HTTPS location, exact hash, independently check equivalent recipient source access and retention before approval. Do not put source download credentials into the receipt.
4. Independent authorized reviewer confirms all the above; configure the GitHub `android-public-release` environment with required independent reviewers and protected deployment branch controls. Put `TAPIK_ANDROID_RELEASE_APPROVAL_JSON` only in that protected environment. Do not add the approval or release key to the repository or print it in logs. The gate is technical evidence enforcement, not legal approval or an independent review itself.

Approval schema, placeholders only (not a usable approval): schema_version=1, source_sha (40 lowercase hex), apk_sha256, source_bundle_sha256, notice_manifest_sha256, signer_cert_sha256 (64 lowercase hex each), source_bundle_url (stable HTTPS), approval_id (review reference), plus real booleans approved_for_public_release, source_binary_correspondence_verified, license_review_approved, source_recipient_delivery_verified. All must be true based on independent evidence; there is no default approval. The receipt attests that the source archive and notice manifest were independently reviewed; the runtime check binds them to the exact approved APK and source and verifies its signature, but does not itself prove source equivalence or legal completeness.

The gate's local interface is:

```sh
python3 tools/check_android_publication.py --apk /path/to/exact-reviewed.apk \
  --source-sha "$(git rev-parse HEAD)" \
  --apksigner "$ANDROID_HOME/build-tools/35.0.0/apksigner"
```

It reads approval only from the protected environment variable. The source SHA must also match actual HEAD. Rebuilding/signing may change APK bytes; if so, approval no longer matches and the workflow refuses publication. Do not work around this by altering the receipt to match unreviewed output. A private build, review and immutable-byte promotion process will be needed if the build is nondeterministic.

## Verification

Seven synthetic tests for positive path, exact true flags, source/APK mismatch, missing notice with matching APK hash, wrong notice hash, signing output/certificate/scheme mismatch and insecure source URL. CLI missing approval exits 1. YAML parsed. No GitHub Actions were run, no real APK built, and no production or release secrets accessed. Existing Android emulator results from the earlier integrated 4bb87c1 commit do not establish this patch or final artifact field acceptance.

This guard covers the normal Android CI publication path only. Other manual release tooling/repository administrator operations must still enforce the same independent review; direct local packager invocation is not public distribution authorization. The root release package builder remains usable for private desktop packaging.
