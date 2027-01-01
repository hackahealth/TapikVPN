# Reproducible resolved-runtime source candidate bundle — 2027-01-02

**Source candidates only; never public APK clearance.**

This opt-in tool uses the exact prior source inventory and actual resolved-runtime audit at aggregate commit `4b275612e6eabf95f9333d8309e483033563be4a`. It pins the aggregate Git blob, all six exact source-audit part blobs, the independently verified graph SHA-256, direct-source catalogs and original project notices. It checks all 53 additional artifact-bearing and five metadata-only coordinates against the actual CI binary/POM digest and size delta before constructing the source acquisition manifest. This does not prove final source/binary correspondence.

## Build a private source-candidate bundle

From repository root in a writable authorized environment:

```sh
python tools/stage_android_source_candidates.py --runtime-delta --catalog > runtime-acquisition.json
mkdir -p private-runtime-sources
python tools/stage_android_source_candidates.py --runtime-delta --input-dir private-runtime-sources --acquire --jobs 4
python tools/stage_android_source_candidates.py --runtime-delta --input-dir private-runtime-sources \
  --out android.runtime-source-candidates.zip --require-complete
```

Use a local authorized environment that can reach the public publisher URLs. The acquisition mode downloads **only absent pinned files**; it re-verifies any pre-existing file, refuses overwritten/mismatched or symlinked input, and reports blocked files while continuing independent inputs. Downloads are bounded, pinned by SHA-256 (and length when audited), and restricted to the known public HTTPS publisher source/metadata hosts; redirects are restricted. No alternate source or modified digest is silently substituted. Acquisition is opt-in; offline stage works without network from already available inputs. The source-only archive does not include resolved binary AAR/JARs, APKs, keystores, credentials, or executable outputs. Published sources.jar archives are retained as source data, not executed.

If only a subset is available, omit `--require-complete` to produce an explicit partial candidate ZIP listing missing inputs. The complete flag requires all *known audited inputs* and makes no representation about unknown final APK inputs or license applicability. No existing output is overwritten. Existing 105-source staging remains available without the new flag.

## Exact known-input manifest

The generated manifest contains **268 distinct file inputs**:

| Kind | Count |
|---|---:|
| Prior native/Go/direct-Java source candidate archives | 105 |
| Additional distinct audited source archives | 55 |
| Actual resolved Maven publisher POMs (all 64) | 64 |
| Available publisher Gradle module metadata | 35 |
| Kotlin empty-module upstream build/descriptor/license files | 5 |
| Supplemental original upstream Material and Kotlinx archives | 2 |
| Guava parent POM | 1 |
| Full Apache 2.0 license text | 1 |
| Total | 268 |

The 55 additional source archives cover 53 artifact-bearing coordinates (52 distinct source archives, because two ConstraintLayout coordinates share one exact-version tag) plus three source archives for separately identified metadata-only coordinates. The two additional BOM metadata-only coordinates have no independently resolved artifact/source archive, and are represented by POM evidence. Do not count metadata-only sources as independently shipped binaries.

Source archive bytes and their exact audited candidate member hashes are checked again at staging. Original Kotlinx 1.6.4 tag LICENSE and NOTICE and Material tag root LICENSE are extracted by exact audited path/hash into `notices/original-upstream`. The verified full Apache license is also included. Other preserved source-header samples are explicitly candidate evidence, not full notice texts. ConstraintLayout shared archive is included once with one deterministic hash-derived pathname. Kotlin stub descriptors/build/license evidence and inherited Guava parent POM pins are retained.

The ZIP includes the selected exact evidence documents (runtime graph, runtime delta, aggregate, six part audits, old source catalogs and original project notice files), a deterministic acquisition manifest, and a receipt with verified SHA-256, bytes, candidate-member digests and missing input paths. The complete output still states `public_release_clearance=false` and `source_binary_correspondence_verified=false`.

## Verification and limits

43 in-memory Python tests passed, including prior 33 candidate/legacy staging cases and 10 new cases for exact production coordinate coverage, shared tag deduplication, original upstream notice hashes, immutable evidence identity, deterministic fixture ZIP/receipt, complete/partial staging, tampered archive/member rejection, acquire-only-absent behavior, acquire continuation and verify-before-write, and opt-in legacy dispatch. Actual committed audit documents were retrieved and hash-validated for the production manifest. The local audit environment was read-only; no full runtime archive acquisition or final real source ZIP was executed/retained in this tooling turn, and no 53 source archives were unnecessarily downloaded again.

The complete candidate package does not include a newly built TapikVPN APK, prove matching generated code/ABI/link inputs/reproducibility, settle copyright/combination/licensing obligations, establish recipient source delivery or replace independent release/legal review. The existing candidate builder and publication guards are not weakened. No remote ref, CI, deployment or release initiated by this tooling.
