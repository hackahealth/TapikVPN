# Android source archive staging checkpoint — 2027-01-02

**HOLD: not public APK release clearance.** Baseline `708d6977178c56ae319538ef791a600bd69a7788`. The new [source archive catalog](android-native-source-archive-catalog-2027-01-02.json) records 28 exact upstream native source-archive downloads read as data, not executed, installed or published. The existing 74 exact Go module archive identities from the [IPtProxy evidence](android-tor-iptproxy-native-evidence-2027-01-01.json) complete a 102-component **source-candidate** acquisition catalog against the builder's 105 required component records. This is not a complete Gradle runtime graph or corresponding-source certification.

## Fresh evidence

- Previously unavailable official OpenVPN 2.6.14 download returned HTTP 403 on two upstream endpoints; the exact [Ubuntu original tar mirror](https://archive.ubuntu.com/ubuntu/pool/main/o/openvpn/openvpn_2.6.14.orig.tar.gz) succeeded. Its SHA-256 matches the existing build recipe exactly: `9eb6a6618352f9e7b771a9d38ae1631b5edfeed6d40233e243e602ddf2195e7a`. The archive includes actual COPYING, COPYRIGHT.GPL and AUTHORS. The existing OpenVPN recipe is not changed.
- All prior archive hash pins for the other native components matched: Mbed TLS, LZO, LZ4, HEV and all four pinned submodules plus libyaml provenance, WireGuard tools/Go/Go standard-library inputs and ELF cleaner, IPtProxy Go toolchain. All source candidates have exact notice paths and hashes.
- Additional previously unpinned source archive hashes: WireGuard Android parent, Tor Android parent, Tor core and five static/build dependencies, IPtProxy wrapper and its exact dnstt replacement. The Tor source archive's core, Equix, HashX and Mulodi notice digests match the preceding source audit. Source archive tarballs do not automatically embed Git submodule content; obtain each separately. Source-candidate hashes do not settle local modifications, generated artifacts, or applicability of every included notice to the APK.
- The archived license/notice filenames are candidates (including build/test/vendor notices); they are neither a blanket license determination nor proof of linked inclusion. Exact copyright/permission notices remain preserved in source and hashed.

## Stage the audited source candidates without trusting operator-rehashed archives

From repository root:

```sh
python tools/stage_android_source_candidates.py --catalog > source-acquisition.json
# Each catalog row contains the exact public HTTPS archive URL, digest and
# relative input filename sources/<component-id>.archive. Obtain archives
# from those locations and verify the recorded SHA-256 before retaining them.
python tools/stage_android_source_candidates.py --input-dir /path/to/private-source-inputs \
  --out /path/to/android.source-candidates.zip
```

The source-only ZIP includes exact verified archive bytes, extracted **notice bytes only** (not executed code), per-component deterministic provenance receipts, a partial manifest, and explicit missing component IDs. It never downloads from an arbitrary URL, silently accepts changed bytes, overwrites an existing ZIP, signs or modifies an APK. A present corrupt archive/hash mismatch blocks the run; genuinely absent archives stay listed as missing. If an upstream archive's packaging changes, it must be audited rather than accepted by overriding its SHA.

The existing `build_android_notice_candidate.py --template` now fills source URLs, audited source digests and exact notice paths for all 102 known candidates, and rechecks each pinned notice hash for the production inventory. The staged `audit.partial.json` intentionally leaves scope, copyright and license selections blank. Do not use the source-only ZIP as a publication artifact or as proof of reproducibility. Use the existing candidate builder only after filling the actual build and review evidence; its report still mandates independent release review.

## Remaining mandatory gates

- Resolve AndroidX core-ktx, appcompat and Material, the full final releaseRuntimeClasspath and every transitive APK DEX/asset/native dependency. Three placeholder records remain in the minimum inventory; the actual dependency graph may require more.
- Reconcile exact APK identity and ABI membership with the compiled source, all link inputs, build/installation scripts, generated configuration, exact NDK/toolchain and local modifications. Git-tag archive retrieval does not establish actual source/binary correspondence.
- Independently review GPL/LGPL combination scope, complete applicable corresponding source, installation/relink rights and CC BY-SA data attribution; then verify recipient-accessible complete source offer and notices beside an exact future APK. No scope/permission conclusion inferred from catalog or staged bundle.
- No public distribution, release flag change, CI bypass, APK rebuild, or operational deployment performed. The actual downloaded bytes were inspected in memory; the audited catalog lets the operator keep them deterministically in private storage. The audit does not claim the 102 archives are already retained together.

## Verification

29 offline unit tests passed (23 existing notice candidate; 6 staging). Files tested as exact UTF-8 source loaded in-memory in the read-only audit environment; no runtime/network execution of downloaded archives. `python -m unittest discover -s tests -p 'test_android_notice_candidate.py'` and `python -m unittest discover -s tests -p 'test_stage_android_source_candidates.py'` reproduce fixture tests in a normal writable checkout.

Actual source-only smoke: downloaded the four exact catalog archives for OpenVPN, Tor core, WireGuard Android parent and HEV; staged all four into a valid 13,918,757-byte ZIP in memory (20 entries, verified archive digests and ZIP CRC test). 101 entries explicitly missing in that deliberately partial smoke; public release clearance false. No source ZIP was retained or distributed by the smoke.
