# Release candidate checkpoint — 2027-01-02

Base source: `f6626d7703d34102ff7d497222ba8921569f9c41` (`dev/integrated-jan02`). The public release manifest is unchanged at 1.0.2. This checkpoint is not a release or a claim of provider/physical-device acceptance.

## Verified source candidate archive

The opt-in runtime acquisition and staging command in [the previous staging instructions](android-runtime-source-bundle-staging-2027-01-02.md) completed against the exact base. Actual publisher inputs verified: **268/268**, zero missing. All 555 ZIP members passed CRC. Original pinned archives/metadata and notices retained.

- `TapikVPN-f6626.runtime-source-candidates.zip`: 299266463 bytes, SHA256 `a3a2c16ce22a661c1e871ff92d7f289cfdc7cb8321e92d44629390cd77428915`.
- `TapikVPN-f6626.staging-receipt.json`: 115506 bytes, SHA256 `d4d2b80931ef627bb1a9fb1d7babe83f19570b46aaaa3d3ac9531db4163b73b4`.
- `all_known_inputs_verified=true`; `source_binary_correspondence_verified=false`; `public_release_clearance=false`. A complete *known-input candidate archive* is not proof of exact APK/build/notice correspondence or licensing compliance. No APK, key, credentials, or distribution feed included. Private evidence; no public upload.

## Independent product corrections

- Normal desktop ZIP creation includes the Linux GUI launcher and desktop entry, Bridge configuration guide and bin README, Windows operator guides, and shared release validation documentation. Normal builder no longer silently omits R2 source-install essentials. The four source ZIP payloads on the desktop packaging lane matched all 511 R2 members byte-for-byte; isolated CI/native install evidence is separate.
- Authenticated Android account catalog exposes the operator-declared Shecan choice when Smart DNS and Bridge default selection are granted; no route or health claim from invalid/missing/untrusted account information.
- Ordinary Android `android.yml` validation uses a disposable signer and does not publish an APK. Explicit public publication requires an independently reviewed, protected-environment approval receipt matching the exact source, signed APK, component notice manifest, source-delivery and release criteria. See [publication gate](android-publication-gate-2027-01-02.md). Historical preview branches/workflows and public downloads are not modified by this checkpoint. No publication approval has been issued.
- README distinguishes existing public download from development, and describes capabilities without guarantees about leaks or detectability.

## Local tests and what remains

Before final Android-view-only change: 985 Python tests, 958 passed, 27 skipped, zero failures. On combined modifications: 18 targeted Python tests succeeded, including packaging, source/UI contracts and publication guard. Chrome 58/58 and Cloudflare Worker 5/5 passed. Exact device installation and signed APK correspondence still require acceptance; no claim of live provider success, all-route UDP/QUIC, fresh Windows installation, or Linux GUI on a target host. For the feature-specific acceptance matrix see [feature acceptance](feature-acceptance-jan02.md).

No main/updater or historical artifact changed. No branch deletion. No deployment/paid credit request. Build the exact candidate with the isolated validation path; only after independent approval and required runtime evidence, create coordinated immutable artifacts and update the distribution manifest.
