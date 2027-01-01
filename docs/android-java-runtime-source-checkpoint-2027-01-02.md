# Android Java/runtime candidate source checkpoint — 2027-01-02

**HOLD: no public APK release clearance.** Exact baseline `4bb87c179374b98917b007f4f51e7dac50d6f161`, guarded Android build run [53202124799](https://github.com/hackahealth/TapikVPN/actions/runs/53202124799). The previous 102/105 source-candidate inventory now identifies all 105 minimum records. That is not the complete final APK dependency graph, corresponding-source certification, or authorization to redistribute.

## What was directly verified

The pinned project declarations in `android/app/build.gradle.kts` select core-ktx 1.13.1, appcompat 1.7.0 and Material 1.12.0; Kotlin plugin is 2.0.21 and the app uses Gradle 8.14.3. Exact selected versions may differ after conflict/platform/variant resolution.

The [machine-readable catalog](android-java-published-source-catalog-2027-01-02.json) records the 12 observed official Google Maven files (3 source jars, 3 AARs, 3 POMs, 3 Gradle module metadata files). SHA-256 and lengths of each were calculated from retrieved bytes. All 3 AAR hashes match the publisher's runtime variant metadata; both AndroidX source jar hashes match their publisher sourcesElements metadata. Material sources.jar is retrieved from its exact canonical artifact URL but the observed .module does not advertise a sourcesElements digest. The two exact AndroidX versionMetadata files also match publisher digests but list API method/class version availability, not git build revisions.

| Direct Maven declaration | Source JAR SHA-256 | AAR SHA-256 |
|---|---|---|
| androidx.core:core-ktx:1.13.1 | b6646f76cd2d59210561dffb16b32a4e5fcca6de37ca027f1dae82bfb0cf6493 | 19ba50d094c7368ede1b4ccf1195ceb83e35970736593f823e5af716f8d05d70 |
| androidx.appcompat:appcompat:1.7.0 | 6e3d3af46fbd9cb51ce6feb791274a9c2da11b64ba7b967a5dd12915e0aa031a | 67189713b30a3fab6971713cc5fab1cb7f022bcf648a257563715c91d719d584 |
| com.google.android.material:material:1.12.0 | 1b9845a2c16ef4c683bee1cf834ff35b21b9a8d5eb849808fa6bc2f0f88b31f4 | 4a672941b626b9ab91ae893ed22598ea53ad69125c858c0a59fa9b90daa5cb08 |

No standalone LICENSE/NOTICE/COPYING/COPYRIGHT entry was observed in any of these source jars, AARs or their classes.jar. All three exact publisher POMs declare Apache-2.0; six sampled source files have AOSP copyright and Apache-2.0 source headers. **These six source-header samples are not full license/notice texts** and do not establish all constituent rights or APK membership. Artifacts and source jars were read as data only. The official [Apache 2.0 full license text](https://www.apache.org/licenses/LICENSE-2.0.txt) was matched to SHA256 `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`, and matches the LICENSE inside Material's official [1.12.0 source-tag archive](https://codeload.github.com/material-components/material-components-android/tar.gz/refs/tags/1.12.0), archive hash `e0f61bf90f9ecafdffd419f981d07b4986cfb1a9aaea0a3f242014067ea1a3cb`. Tagged source tree still does not prove actual Maven build correspondence; the AndroidX upstream build revision is separately open.

## Candidate packaging

The offline stage catalog now covers 105/105 minimum record identifiers (102 previous audited native/Go sources and three published Java source-jar candidates). Java receipts explicitly label `SAMPLED_SOURCE_HEADERS_ONLY_FULL_APACHE_TEXT_SEPARATELY_REQUIRED`. The production candidate builder requires the exact Java source jars, exact publisher POM/module bytes, matching original AARs containing classes.jar (AARs hashed, not redistributed by candidate builder), and separate exact Apache full license text at `evidence/java-apache-2.0-license`. Template paths and hashes come from the pinned catalog. The new evidence is not a release clearance; the entire candidate report remains `public_release_clearance=false`.

## Obtain the actual resolved graph, not publisher-declared requirements

The exact baseline has no Gradle lockfiles. The guarded CI run above passed build/signature/emulator validation, but its log does not include a resolved releaseRuntimeClasspath report. The read-only audit environment has Java but no usable Gradle installation/Android SDK; actual graph resolution here was not possible. Runtime requirements stored in the catalog are **publisher-declared** requirements from the exact .module files, not selected versions.

The new opt-in init script `tools/android-runtime-evidence.init.gradle` is intended for a trusted checkout/runner with the exact Gradle/SDK/toolchain, and is not part of CI by default. It is reviewed but was **not runtime-tested** in this environment. Run in a read-only evidence step (allow Gradle's normal cache/build-system writes as required), capture output privately and check JSON:

```sh
cd android
git rev-parse HEAD
./gradlew --offline -I ../tools/android-runtime-evidence.init.gradle :app:tapikRuntimeEvidence --quiet > release-runtime-graph.json
./gradlew --offline :app:dependencies --configuration releaseRuntimeClasspath > release-runtime-dependencies.txt
./gradlew --offline :app:dependencyInsight --configuration releaseRuntimeClasspath --dependency androidx.core:core
./gradlew --offline :app:dependencyInsight --configuration releaseRuntimeClasspath --dependency androidx.appcompat:appcompat
./gradlew --offline :app:dependencyInsight --configuration releaseRuntimeClasspath --dependency com.google.android.material:material
```

If cache is unavailable, use an authorized online local build environment (only approved repositories), not an unapproved CI dispatch. The capture intends to enumerate module selections, dependency edges including constraints, exact resolved artifact filenames/hashes/sizes, and components without artifacts for separate review (e.g. BOMs, not necessarily shipped). It fails on unresolved or unexpected non-Maven components rather than declaring success. No local paths or credentials are intentionally emitted. Preserve the report alongside exact commit and build inputs. Check the report for selected-version mismatches or additional direct/transitive components; fetch each exact publisher artifact/source/license and extend inventory and candidate closure before distribution. Validate capture on the same exact build environment and reconcile with final signed APK DEX, resources/assets and native ABIs. Include full applicable upstream notices and license texts, and review source/binary correspondence, build/installation information, legal scope, and recipient source access.

## Verified in this pass

- 33/33 Python tests passed in memory (27 candidate-builder, 6 staging), including new production-style fixture checks for rehashed full license/POM rejection and classes.jar requirement. Exact repository-sourced native and IPtProxy evidence loaded and hash verified; new catalog source and tests loaded in-memory due read-only filesystem.
- Actual three-source Java staging smoke generated an in-memory 1,718,474-byte ZIP, 14 entries, all three hashes and ZIP CRC verification passed. 102 other records deliberately absent from that scoped smoke. No retained/distributed source archive or APK.
- No additional CI, deployment, APK build, or publication performed. The actual full releaseRuntimeClasspath, resource/binary/source mapping, all transitive notices and independent release/legal review remain mandatory.
