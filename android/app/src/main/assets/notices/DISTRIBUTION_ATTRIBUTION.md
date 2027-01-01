# Distribution Attribution & Contributor Provenance

TAPIK/TapikVPN's original source is MIT-licensed. The controlling notice is the repository root `LICENSE` (Copyright (c) 2026 yaghoob tayyebi). Branding and packaging changes do not transfer copyright ownership. Every redistributable copy or substantial portion must retain the original copyright and permission notice and applicable third-party notices. Modified versions may add accurate attribution for their own changes; they may not erase the original notice or claim authorship of pre-existing work. MIT does not require a fork to retain the product name or logo.

## Distribution checklist

- Keep the root `LICENSE` and `THIRD_PARTY.md` intact. The Chrome extension source and APK notices assets mirror their exact bytes; the build verifies equality. Standard Android assets live under `assets/notices/`. Preserve both files in every desktop/Bridge/Linux/Chrome package and any future rebrand.
- Do not retrofit or overwrite historical signed APKs or ZIPs. Issue a new version after verifying the new artifact's checksum, attribution contents, and other release criteria. A missing notice in a historical package is not fixed by changing repository source alone.
- Record every imported code contribution with exact upstream repository/path/tag or commit, acquisition date, upstream copyright/author, licensed terms, local files changed, and a note distinguishing copied/adapted code from independently written ideas or interoperability work. Retain relevant license text, original headers, and any required NOTICE files. Do not guess authorship from branding or change original copyright lines.
- Treat a public repository with no license or ambiguous provenance as not cleared for copying. Obtain permission or independently implement based on documented public interfaces; record the decision and do not infer permission from repository visibility.
- Verify native runtime and dependency redistribution obligations separately; inclusion of the project's MIT notice is **not** certification of all bundled dependency obligations. Android includes separately licensed native runtimes and dependencies (see pinned source recipe in `android/scripts/fetch-hev.sh`, `android/scripts/build-openvpn.sh`, and `android/app/build.gradle.kts`), including OpenVPN, HEV, mbed TLS, LZO, LZ4, Tor/WireGuard-related dependencies. Review the exact license statements and accompanying source/notice requirements of the compiled versions before any new public binary distribution. GPL-covered binaries must have a reviewed corresponding-source/redistribution method as applicable, not only an MIT notice. Preserve upstream copyright and do not relabel a third-party executable MIT.
- Verify published artifact membership and byte equality of required notices. Record version, SHA-256, included source commit and dependencies. Keep the existing public package unchanged until the new version is authorized and validated.

## Existing third-party attribution

See the original root `THIRD_PARTY.md` for FilterNet, Project Nayuki, Behno-VPN, WireGuardKit and independent runtime acknowledgments. The copy shipped with this package is kept identical to the repository source. Upstream runtime licenses and third-party rights are not replaced by this document.

### New upstream intake rule

Every future dependency, port, adaptation or external interoperability feature must record the upstream repository/project, author or copyright holder as applicable, exact revision/version, license and the nature of reuse. Update the README credits index and THIRD_PARTY.md; retain any original source header and full required notices. Mark compared/rejected projects as research only. If binaries are included, identify their exact version and applicable redistribution/corresponding-source obligations before release. Never imply a third-party service or software license authorizes access to endpoints, accounts or credentials.
