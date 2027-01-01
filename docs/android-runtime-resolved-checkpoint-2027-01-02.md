# Actual Android release runtime graph — 2027-01-02

**HOLD: no public APK distribution clearance.** Exact application/source evidence base `10fa5aea7c7241f59fb12b82223a51b8a747b03b`, graph-evidence checkout `6f480206b46797ef516144c6903eef3b803fea92`. [Android graph-only CI 53205667207](https://github.com/hackahealth/TapikVPN/actions/runs/53205667207), job [164762685005](https://github.com/hackahealth/TapikVPN/actions/runs/53205667207/job/164762685005), passed. The exact source-base/diff guard passed before resolution. Ordinary APK build, install-test and isolated-candidate jobs were all skipped; artifact listing was empty. No APK, native build, signing, upload, emulator or release writes occurred in this checkpoint. Main still `4856951f2514253c745f08a2930e8055fb8b570e`. New Python regression [53205667177](https://github.com/hackahealth/TapikVPN/actions/runs/53205667177) passed (967 cases, 20 skips, 947 passed).

## Actual resolved graph data

The [full sanitized report](android-runtime-resolved-evidence-2027-01-02.json) preserves the exact JSON body between validated CI log markers, with runner timestamp prefixes removed and one final LF, 129,991 ASCII bytes, SHA-256 `fadc74d2c6a99e2dbae5faed78cfe5c9c6ea748895e22f2a942579bb02569a5a`. The [machine-readable additional dependency inventory](android-runtime-additional-source-audit-2027-01-02.json) lists every additional resolved Maven coordinate with actual artifact SHA-256/size/name, publisher POM hash/license declarations, and explicit required source/notice review status. It separates artifact-bearing and no-artifact metadata entries.

| Evidence | Exact count |
|---|---:|
| Gradle runtime graph components, including :app | 65 |
| Maven coordinates | 64 |
| Resolved edges | 269 |
| Artifact rows | 63 |
| Distinct artifact-bearing Maven coordinates | 59 |
| Known direct AAR hashes matched | 6/6 |
| Additional Maven components (beyond known direct six) | 58 |
| Additional artifact-bearing coordinates | 53 |
| Additional no-artifact component coordinates | 5 |
| Publisher POMs retrieved | 64/64 |
| Direct publisher license declarations | 63/64 |
| Explicit archive notice member candidates found | 0 |

The four duplicated identical artifact rows are core 1.13.1, fragment 1.5.4, lifecycle-viewmodel 2.6.2 and localbroadcastmanager 1.1.0. The exact full report preserves all rows; the delta list deduplicates by coordinate, filename and digest.

## Parallel source audit delta

| Group | Additional artifact-bearing | No-artifact metadata |
|---|---:|---:|
| AndroidX | 45 | 1 |
| Google | 2 | 0 |
| Kotlin | 3 | 2 |
| Kotlinx | 2 | 2 |
| JetBrains | 1 | 0 |
| Total | 53 | 5 |

All additional coordinates except Guava listenablefuture 1.0 have a publisher POM direct Apache 2.0 license declaration (variant name spellings preserved in JSON). Guava POM has a parent but no direct license declaration; the parent, actual source and rights still require review. Publisher metadata is preliminary: it does not prove the actual metadata selected by Gradle, complete source archive, or final APK inclusion.

The 5 no-artifact coordinates in this exact runtime graph are annotation 1.6.0, Kotlin BOM 1.8.22, Kotlin stdlib-common 2.0.21, Kotlinx coroutines BOM 1.6.4 and Kotlinx coroutines-core 1.6.4. Review variant/BOM metadata separately; do not count these as independently shipped binaries without actual APK evidence. The resolved artifacts include annotation-jvm and coroutines-core-jvm coordinates.

The bounded explicit member scan returned zero candidate LICENSE/NOTICE-style entries across all resolved AAR/JAR and nested classes.jar artifacts, and no warnings. This is a limited filename-based inspection, not a finding that there are no copyright notices or additional applicable obligations. Audit actual source files, metadata, resources and nested inputs.

## Remaining gates

- Use the additional inventory to retrieve exact source candidates for 53 distinct additional artifact-bearing coordinates, hash/verify source and standalone/full notices, and review the 5 metadata-only coordinates. The old 105/105 was the prior minimum source-candidate catalog, not full actual graph coverage. The new 53 coordinates are not automatically cleared and may expand corresponding-source obligations further.
- Resolve exact original versus transformed artifact bytes, final signed APK DEX/resource/asset/ABI source mapping, generated/native build/link inputs and actual linked/combined licenses. Verify all applicable license, source/relink/installation and data obligations and complete source access beside the exact authorized APK.
- Independent legal/release review remains mandatory. The evidence report and candidate tooling retain `public_release_clearance=false`.
- This documentation-only evidence commit has no ref update and does not trigger CI. No binary, secret, customer data, raw private runner log or executable artifact is included.
