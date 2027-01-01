# Android offline notices and corresponding-source candidate

**This is a blocked-until-evidence packaging aid, not public release approval, and not a license change.** It uses the audited source baseline 179fc9746179dd511b639cef8445408cd0687914 and the [versioned native redistribution inventory](https://github.com/hackahealth/TapikVPN/blob/f0e88dd34d58e8badb4c917cef226a0af6b05b06/docs/android-native-redistribution-inventory-2027-01-01.md). It never fetches dependencies, starts a build, creates a release, operates on a signed APK, or invokes CI. Historical ZIPs/APKs stay untouched. The result always says `CANDIDATE_ONLY_NOT_RELEASE_CLEARANCE`.

## Offline entry point (Python standard library)

```sh
python tools/build_android_notice_candidate.py --template > audit.json
# Place audit.json and the exact downloaded/audited inputs in an operator-controlled input directory.
# Replace empty fields and all placeholder hashes/notice paths using actual evidence.
python tools/build_android_notice_candidate.py --input-dir /path/to/offline-inputs --manifest audit.json --out android-source-notice-candidate.zip
python -m unittest discover -s tests -p test_android_notice_candidate.py
```

All input file paths must be relative to the input directory. No symlink input or path traversal is accepted. Output must be a **new** ZIP; existing files are refused. Missing or mismatched files, versions, original MIT notice, expected AAR members, mandatory source components or required groups return exit 2 with a BLOCKED message, and remove only the newly created incomplete ZIP. The template is intentionally incomplete; it cannot be used to pass the gate. There is no network or CI option.

The generated template covers the known minimum components (expanded following the exact archive and native build-license evidence) based on the audit. It is not a complete dependency graph. Provide extra entries for every remaining resolved dependency and applicable tool/runtime material, including exact releaseRuntimeClasspath, Go, JNI, assets, and any transitive dependencies in the actual final APK. Record explicit reasons and source for each; do not omit a required library just because its package name is absent from higher-level POM metadata.

## Manifest inputs

- `inventory_baseline` is fixed. `release_source_commit`, `release_version` and `candidate_apk_sha256` identify the intended future candidate. The APK digest is **operator-supplied**, recorded for linking evidence, not independently validated by this tool. No APK bytes are read or altered.
- `root_notices` requires LICENSE, THIRD_PARTY.md and DISTRIBUTION_ATTRIBUTION.md from the release source. The original LICENSE hash from the audited baseline is pinned, and must be retained. Verify the other two (and any new credits) against the release commit independently; the tool checks the supplied input digests and does not infer a future commit's contents.
- Each component must have exact revision/version, license expression, copyright-holder/notice attribution, public HTTPS source URL, redistribution scope, corresponding source archive with SHA-256, source-provenance record and the precise list of upstream license/NOTICE file paths within that archive. The source archive can be ZIP or compressed/uncompressed TAR regardless of extension. Do **not** substitute a hand-written license summary or a different upstream version. All known OpenVPN recipe tar hashes and downloaded WireGuard, Tor and IPtProxy AAR hashes are pinned. The OpenVPN source archives were subsequently independently verified; the required COPYING and COPYRIGHT.GPL are both pinned by member path. Five HEV archives, the upstream libyaml source notice and verified WireGuard dependency sources have also been pinned. The candidate requires a separate Tor combined corresponding-source group; evidence of its actual GPL build and LGPL constituents remains a public release gate.
- The AAR files for WireGuard, Tor and IPtProxy are required for checking exact hashes and expected JNI entries; they are not redistributed in the source/notice candidate. This is intentionally separate from APK distribution.
- Notices are read directly, byte-for-byte, from the supplied source archive; no extraction of entire source trees occurs. Known tar members are required: OpenVPN COPYING, mbed TLS LICENSE and framework/LICENSE, LZO COPYING and LZ4 lib/LICENSE plus root LICENSE. Other expected upstream notice basenames are checked, but the operator must list **all** applicable notice members, including source-specific and NOTICE files. Archive-source correspondence for Git tags/gitlinks and unpinned digests remains a manual/source provenance review; hashing is not authentication of their claimed revision.
- Required global files: release-runtime-graph, abi-inventory, build-inputs, recursive-source-resolution, license-scope-review and source-delivery-plan. Each is a real operator-supplied evidence artifact with its expected digest (not a placeholder). The script checks required presence and bytes, not the substantive accuracy of the evidence.
- Three groups are required: openvpn-linked, wireguard-native and iptproxy-combined. Their known minimum component members must be present. Extend the group lists to reflect the actual transitive linked/combined scope. Supply build-recipes, patches-and-config, installation-instructions, scope-review for each with matching digests. Source artifacts need to contain the complete corresponding source of GPL-covered components and work, as applicable, not merely the few upstream notice files or a URL. An actual source distribution method and version-specific GPL review are mandatory before release.

Example component shape (illustrative, not valid hash/input):

```json
{
  "revision": "2.6.14",
  "license_expression": "GPL-2.0-only with upstream documented linking exceptions",
  "copyright": "OpenVPN Inc and applicable contributors",
  "source_url": "https://swupdate.openvpn.net/community/releases/openvpn-2.6.14.tar.gz",
  "redistribution_scope": "actual OpenVPN executable and verified linked source inputs",
  "source": {"path": "sources/openvpn.archive", "sha256": "9eb6a6618352f9e7b771a9d38ae1631b5edfeed6d40233e243e602ddf2195e7a"},
  "source_provenance": {"path": "evidence/components/openvpn.txt", "sha256": "REPLACE_WITH_EXACT_SHA256"},
  "notice_members": ["openvpn-2.6.14/COPYING"]
}
```

## Output and subsequent release gates

The ZIP contains original source archives (not extracted code), exact source notice bytes, project notice files, and operator evidence. CANDIDATE-MANIFEST.json includes deterministic file records (SHA-256, byte length, included true/false), component revisions, declared license expression, copyright, source URLs and group membership. The ZIP is deterministic for equal input bytes, manifest values and Python compression environment. It contains no AAR/input APK binary or release signing key. Keep secrets/credentials out of the entire input set; the script does not identify or redact secrets in submitted evidence/source files. Review ZIP before sharing.

Inputs are read into memory: each is limited to 512 MiB and combined inputs to 2 GiB; selected source notices are limited to 8 MiB each, and ZIP/TAR archive metadata is bounded. Work on an adequately provisioned offline machine. If legal source closure exceeds these limits, the tool refuses; design a reviewed segmented/streaming method rather than omitting required source. Verify resulting ZIP checksum independently.

**P0 remains OPEN after any successful candidate build.** Review the actual APK's all-ABI/DEX/assets closure, reproduce matching source, confirm wireguard-tools GPLv2 and Lyrebird mixed GPL3/BSD obligations and actual combined-work scope, document any LGPL conditions discovered and provide appropriate recipient source delivery. Verify exact notice inclusion in a newly produced signed APK and confirm release consent. This tool cannot validate legal permission, decide whether GPL terms extend to particular app/JNI combinations, certify source completeness, or authorize publication.

All tests are synthetic and offline; no complete operator-provided real source closure or signed production candidate was made as part of this initial tool implementation.

The pinned actual IPtProxy ELF Go metadata audit requires all 74 verified non-replaced module source archives and every identified notice path, plus the two local replacement candidates and Go 1.27.4 toolchain source. The Tor corresponding-source group also requires the two nested LGPL notice paths and explicit GeoIP data attribution evidence. A 76-module graph and recorded notice bytes still do not establish complete corresponding source or final APK distribution rights. See [Tor/IPtProxy evidence](android-tor-iptproxy-source-closure-2027-01-01.md).
