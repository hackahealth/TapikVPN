# Offline APK evidence correspondence checker — 2027-01-02

**Not a release clearance.** The known source archive contains source candidates, not proven corresponding source. The verifier binds the staged archive to the pinned acquisition manifest SHA256 079a542dfd14579dc68e20fbbf55cbbd7b763d02dbb173de00f533424400a8dc and graph SHA256 fadc74d2c6a99e2dbae5faed78cfe5c9c6ea748895e22f2a942579bb02569a5a. It never opens the network, executes an APK or uses a signing key. A real signed candidate is not supplied in this phase and all acceptance remains open.

## Run on a private retained build

```sh
python tools/verify_android_correspondence.py \
  --apk candidate.apk --source-bundle TapikVPN-f6626.runtime-source-candidates.zip \
  --runtime-input-dir retained-gradle-inputs --evidence-dir retained-build-evidence \
  --build-evidence build-evidence.json --source-sha EXACT_REVIEWED_SOURCE_COMMIT \
  > correspondence-report.json
```

Stage each actual original resolved AAR/JAR from the private Gradle build under `retained-gradle-inputs/<sha256>/<basename>`; the graph supplies the exact coordinate/digest/size. The checker refuses conflicting artifact/native paths, mismatched original bytes, duplicate/unsafe archive members and symlinked input paths; missing inputs are explicitly listed, not fetched. Exact AAR JNI members are compared to the final APK lib paths using uncompressed SHA-256 and byte size. A transformed/stripped native member whose bytes differ is deliberately unresolved; compiler/linker evidence and pre/post transform provenance are necessary for a later stronger verifier. The checker requires HEV and OpenVPN local build output for all four configured ABIs and verifies the retained native output bytes, plus a separately retained actual build-evidence file digest. Other unexpected APK native libraries must also have actual retained local build output and provenance.

The staging graph has 65 components including :app and 63 artifact rows, some duplicate coordinate/artifact rows; do not equate these counts with separately shipped binary components. The source receipt verification checks each of 268 actual source inputs against the pinned manifest and receipt; source candidate manifest and receipt flags must remain false for public clearance and correspondence certification.

## Required build evidence schema

`build-evidence.json` top-level:
- schema = `tapik-apk-build-evidence-v1`, source_sha = exact reviewed SHA, apk_sha256, source_bundle_sha256, notice_manifest_sha256.
- members: object keyed by every actual non-directory APK ZIP member path, with exact uncompressed `sha256`, `bytes` and `origins` (list of full graph coordinate, :app, local-native APK path, or packaging); DEX, manifest and resource table require actual component or project origin, not packaging alone. Both mapping directions must agree. Signing entries are still included in the complete hash inventory; outer APK hash binds signed bytes and separate gate verifies signature.
- coordinates: object keyed by every graph component (including :app and metadata-only). Each record includes `disposition`: included, metadata_only or not_packaged; `apk_members`: exact member paths, empty only for nonincluded dispositions; `evidence_path`, `evidence_sha256`: retained real build trace file within evidence directory. Actual trace semantics must be independently audited; a synthetic ledger is not proof. Metadata-only status may only be used for graph-designated metadata-only components.
- local_native: object keyed by actual APK lib paths for outputs not directly byte-matched to an AAR; each has sha256, bytes, output_path (retained actual local-build output, relative to evidence directory), build_evidence_path and build_evidence_sha256. All real build/ABI/patch/linked-component traces remain independently reviewable.

The embedded `assets/notices/components/manifest.json` has schema `tapik-apk-component-notices-v1`, components object keyed by the same graph coordinates and local-native APK paths. Each record includes notices list of `path` (under assets/notices/components/), sha256, bytes; actual file bytes are required. Use disposition not_packaged and an empty notices list only when the corresponding component mapping is metadata_only or not_packaged. Both original native and Java notice candidate archives must be reviewed for exact applicability first. This schema is a final selected notice index, not a substitute for upstream original notices or the candidate extraction indexes. Independent review must check whether these selected files satisfy all legal obligations; merely listing or hashing text does not prove this.

The tool checks technical identity and consistency only. Exit 2 = missing/unresolved/error; exit 0 = known-input mapping structurally consistent, **never** public release clearance; both public_release_clearance and source_binary_correspondence_verified remain false. An independent reviewer must inspect actual build records, source/DEX transformations, native linkage/toolchain and selected notices, legal scope, corresponding-source completeness and recipient delivery. The separate publication gate binds that independent approval to an exact signed APK, source SHA and manifest hash. Never turn this report into an approval automatically.

## Validation

Seven synthetic tests passed, including source tamper/missing inputs, exact runtime archive/native relation, mismatched binaries, unknown/missing mapping, evidence hash mismatch, altered notices, and explicit unresolved native byte transformation. The actual staged 268-input source archive was fully re-read: 268/268 verified, zero missing; graph 65 components and 63 rows. No actual APK, actual resolved local binary directory, final build output/trace or legal approval was supplied. Therefore real APK correspondence remains open. No CI or publication performed.
