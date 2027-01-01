# Android retained input and notice evidence — second checkpoint

This is a development checkpoint, not a distribution approval. Source pin `f6626d7703d34102ff7d497222ba8921569f9c41`; integrated product view `da15493df1870b1b7d57d6f236ea932ca15c181b`. No public bundle, APK, update manifest or signing key has been modified.

## Actual retained runtime inputs

All 59 distinct resolved original AAR/JAR inputs (63 graph rows) acquired from the official exact-version sources or reused after matching SHA-256 and size. Zero missing; 59,048,732 raw bytes. The private ZIP has 60 entries, all CRC clean. One initial IPtProxy acquisition failed its digest and was rejected; the same official Maven origin returned the exact pinned bytes on retry. No substitute version or binary executed.

- `TapikVPN-f6626.retained-gradle-inputs-complete.zip`: 57,651,148 bytes, SHA-256 `917fefabc8e2434fc130834a399e767db19bd700b5d1398c4516a7169e5032ad`.
- Manifest 30,576 bytes, SHA-256 `8010168badf93d4d6196db8c7710689aba9700c1d31a3425085b26b79593e5d1`.
- Independent local run of `verify_sources` and `inspect_runtime` against the actual retained archives: **268/268 source inputs, 59/59 original runtime artifacts, 18 distinct expected JNI library paths from the AARs; zero missing, zero unresolved in these two phases**. This is not a comparison of the final APK after compilation and transforms.

## Native notice candidates

Private deterministic ZIP `TapikVPN-f6626.native-notice-candidates-v3.zip`: 464,702 bytes, SHA-256 `0c9dbbee099aea2cba95be2fff670f014ad20b09f457da9d9ff7376651c60ae1`; 249 ZIP members CRC clean, independently byte-identical repeat. Inventory SHA-256 `235ef9ebf629bcb673ddcc8aedf4af164e2e89a703736fb15e1896d91a7345e2` (133,508 bytes). All 102 original native/Go archive hashes rechecked, 227 audited pinned copyright/notice candidates and five additional candidates extracted without execution. Four original IPFire GeoIP headers and original data hashes; Tor/Tor Android IPv4 and IPv6 source data hashes match. Four OpenVPN recipe hashes and HEV recipe pin match; original build/root attribution preserved. The candidate is not proof of link scope, actual generated binaries/ELF/NDK toolchain, full GeoIP redistribution conditions or complete copyleft source obligations.

## Java/Maven runtime notice candidates

Private R3 evidence ZIP `JAVA-RUNTIME-NOTICE-EVIDENCE-R3.zip`, 117,377 bytes, SHA-256 `25a33cc4457242a81b4037bbda0d96d6c57eb814b846d6ac083c7626466d3915`; manifest 277,734 bytes SHA-256 `d04f0217c2859a6422ac01f2396a4b545a4957ba368e8563893dbb0b29e282da`. 81 entries CRC and every file hash verified. Checked 64 graph Maven coordinates, 65 published+inherited parent POMs, 63 source scans and 56 actual exact non-native binaries (including nested archives), 15 upstream Kotlin exact Git blobs and 14 distinct full text files. 50 components have canonical full license only with component-specific original notice not observed; five metadata-only, six original-text candidates and three native wrappers handled separately. Kotlin upstream license README explicitly identifies Boost 1.0, Guava Apache and GWT Apache runtime-derived code; MathJVM.kt and UnsignedJVM.kt actual published-source bytes agree with exact upstream and their compiled class members were located in pinned Kotlin runtime artifacts. Original full texts and copyright mapping preserved; compiler-only Kotlin notice is not mistaken for runtime proof. Final applicability and selected APK notice content remain open.

## Regression and desktop packet

Actual Python CI run 53215521945 on `da15493d` reported 986 tests, one failure and 20 skips. Exact failure: `test_locale_keys_and_unsupported_standalone_smartdns` expected 25 translations while the new paired Shecan labels correctly introduced 27. Reproduced locally and corrected the fixture to require all 27 explicit keys, unique and matching across locales, nonblank labels and format-placeholder parity; no product validation weakened. Normal desktop ZIP builder now includes the updated feature acceptance guide in all appropriate source-install packages.

Private desktop R3 source-install bundle `TapikVPN-desktop-install-source-candidate-r3-da15493.zip`: 2,157,055 bytes, SHA-256 `d41090189fddbfed9ac7ccf0d98b2f813dbd5560541024d6251c4723d8ed399b`; 514 exact Git-blob-verified nested files (168 Bridge, 170 Windows, 154 Linux, 22 Chrome), all ZIP CRC checks passed. It is not a standalone executable installer nor real OS/provider acceptance.

Final combined local Python regression: 993 tests, 966 passed, 27 skipped, zero failures; 23 focused combined cases including the new offline correspondence verifier. Previous isolated actual Kotlin/JVM 11, Chrome 58, Worker 5 passed. Android CI on da15493d is separate, nonpublishing validation. The succeeding changes are Python packaging/tests/evidence tooling only; no Android application source changed.

## Remaining release gate

See [offline correspondence](android-offline-correspondence-2027-01-02.md) and [publication gate](android-publication-gate-2027-01-02.md). Generate and retain the actual build trace and compiled APK for the exact final product tree. Verify transformed APK native entries, DEX/resources and the selected embedded component notice index against the actual input archives. Resolve original notice applicability, license/combination/recipient source delivery and obtain independent approval. The technical verifier always refuses to assert public release clearance or full binary/source correspondence; an absent build trace or notice cannot be accepted automatically. Actual route/provider and device/OS field acceptance is still distinct. Public main/updater 1.0.2 remains unchanged.
