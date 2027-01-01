# OpenVPN native source-group evidence (2027-01-01)

**Source acquisition and exact pin verification: 4/4 PASS. Corresponding-source and public APK release gates: OPEN.** This is the OpenVPN/mbed TLS/LZO/LZ4 subgroup only. It does not cover WireGuard, Tor/IPtProxy, HEV or the final Gradle/APK closure, and is not legal certification.

Baseline [52f821effab07dbbd5cc1846c17d315748e9ca67](https://github.com/hackahealth/TapikVPN/tree/52f821effab07dbbd5cc1846c17d315748e9ca67). The [actual build recipe](https://github.com/hackahealth/TapikVPN/blob/52f821effab07dbbd5cc1846c17d315748e9ca67/android/scripts/build-openvpn.sh) has Git blob `c97c926bf591bdabb74f693fa5a665dbe1ce43fb`, SHA-256 `226344f45b99be3255409d7d0d54d046b58fd66a3517a7e33f22c89aa97f3d13`. No source code was modified or built; archive data was read in memory, no binaries were executed, no license files were fabricated, no source or binary archives were published to GitHub. These source retrieval URLs and hash records are durable evidence; they do not themselves make the complete corresponding source available to every binary recipient.

## Exact source acquisitions

Downloads were read and SHA-256 computed directly from each archive. The release asset is distinguishable from the generated GitHub tag archive.

| Component | Official/authorized source file actually retrieved | Bytes | SHA-256 (matches exact recipe pin) |
|---|---|---:|---|
| OpenVPN 2.6.14 | [Official upstream GitHub Release asset](https://github.com/OpenVPN/openvpn/releases/download/v2.6.14/openvpn-2.6.14.tar.gz) listed on [its release page](https://github.com/OpenVPN/openvpn/releases/tag/v2.6.14) | 1,926,343 | `9eb6a6618352f9e7b771a9d38ae1631b5edfeed6d40233e243e602ddf2195e7a` |
| Mbed TLS 3.6.5 | [Ubuntu official original source archive over HTTPS](https://archive.ubuntu.com/ubuntu/pool/universe/m/mbedtls/mbedtls_3.6.5.orig.tar.bz2) | 5,367,178 | `4a11f1777bb95bf4ad96721cac945a26e04bf19f57d905f241fe77ebeddf46d8` |
| LZO 2.10 | [Ubuntu official original source archive over HTTPS](https://archive.ubuntu.com/ubuntu/pool/main/l/lzo2/lzo2_2.10.orig.tar.gz) | 600,622 | `c0f892943208266f9b6543b3ae308fab6284c5c90e627931446fb49b4221a072` |
| LZ4 1.9.4 | [Ubuntu official original source archive over HTTPS](https://archive.ubuntu.com/ubuntu/pool/main/l/lz4/lz4_1.9.4.orig.tar.gz) | 354,063 | `0b0e3aa07c8c063ddf40b082bdf7e37a1562bda40a0ff5272957f3e987e0e54b` |

Earlier audit received HTTP 403 from the recipe's OpenVPN `swupdate.openvpn.net` endpoint. That denied endpoint was not retried or bypassed. The upstream project independently publishes an official release asset on GitHub, and the bytes match the existing recipe pin exactly. No substitution of source is needed for evidence. The recipe itself is unchanged: availability at its original endpoint remains unresolved in this environment. The GitHub release also lists a detached signature file; signature verification was **not** performed in this review.

For comparison only, GitHub's [generated tag archive](https://codeload.github.com/OpenVPN/openvpn/tar.gz/refs/tags/v2.6.14) was examined. SHA-256 `a48131afa86ad7c90d16748ecea76ae519a81f2dc37521941a373c54d41f4c77`, 1,225,106 bytes. This is **not the recipe-pinned release archive** and must not be used as if identical; it lacks the generated configure/Makefile.in files present in the official release asset. Exact release includes configure (681,653 bytes), config.h.in (19,045), src/openvpn/Makefile.in (48,480), src/compat/Makefile.in (22,354).

## Actual license member hashes

These are exact bytes read directly from the four source archives. Use all applicable full upstream license files, not a paraphrase or just the root project MIT.

| Actual member | Bytes | SHA-256 |
|---|---:|---|
| openvpn-2.6.14/COPYING | 11,685 | `89ead6308d142175025e06a8bd1621d406b26e2a72cc4106c10a74102eeb3560` |
| openvpn-2.6.14/COPYRIGHT.GPL | 18,026 | `1fcb78d7e478bb8a9408010bdc91b36e213b1facfad093df3f7ce7e28af19043` |
| mbedtls-3.6.5/LICENSE | 29,852 | `9b405ef4c89342f5eae1dd828882f931747f71001cfba7d114801039b52ad09b` |
| mbedtls-3.6.5/framework/LICENSE | 29,861 | `11402351e38392230bb8934ba1095c0c0049a296c0f8821f76e4672dff54b490` |
| lzo-2.10/COPYING | 18,092 | `8177f97513213526df2cf6184d8ff986c675afb514d4e68a404010521b880643` |
| lz4-1.9.4/LICENSE | 635 | `2949fcf758d3c9bcb05f8393ca42cadfa15be04eb4ae4b3327c4ad7957511e1b` |
| lz4-1.9.4/lib/LICENSE | 1,311 | `8b58c446121a109ccf32edc094bba3010a3d85e4ee3702950db55e4d3e87736c` |

- OpenVPN [COPYING at tagged source](https://github.com/OpenVPN/openvpn/blob/v2.6.14/COPYING) documents GPL v2 and separate OpenSSL/Apache-2.0 linking exceptions. COPYRIGHT.GPL in the exact release contains the GPL version 2 license itself. **Both files must be kept**. COPYing also describes separately licensed components; evaluate against actually linked objects. Do not treat the whole executable as MIT.
- Mbed TLS [tag LICENSE](https://github.com/Mbed-TLS/mbedtls/blob/v3.6.5/LICENSE) and exact root/framework files show Apache-2.0 OR GPL-2.0-or-later. The chosen licensing route and applicability of OpenVPN's linking exception to this exact combined executable must be documented. Treating Mbed TLS as exclusively Apache-2.0 would be inaccurate.
- LZO archive contains GPLv2 COPYING. All 103 .c/.h files found under its src/ and include/ directories had the version-2-or-later GPL markers in the inspected first 5,000 bytes. This establishes broad source-file evidence for GPL-2.0-or-later, not solely GPL2-only. Example: src/lzo1x_1.c, src/lzo_init.c and include/lzo/lzoconf.h. Retain all original notices, copyright of Markus Franz Xaver Johannes Oberhumer, license text, actual source/build material; no separate commercial license assumed.
- LZ4 [lib LICENSE](https://github.com/lz4/lz4/blob/v1.9.4/lib/LICENSE) is BSD-2-Clause; the exact root LICENSE differentiates library BSD from generally GPLv2 non-library files. The recipe compiles only lib/liblz4.a, not the CLI. Full source archive also contains examples/COPYING, programs/COPYING, tests/COPYING and contrib notices; these remain preserved in the intact tar, even if not applicable to final compiled library notices. Do not infer CLI redistribution rights from the library alone.

## Recipe and actual corresponding-source build inputs

The exact script controls:

- Target output: `android/app/src/main/jniLibs/<abi>/libopenvpn.so`, a stripped OpenVPN executable (not a statement about final APK contents). Default ABIs armeabi-v7a, arm64-v8a, x86, x86_64; Android API 26; NDK default 27.2.12479018 and linux-x86_64 LLVM tools. Record actual NDK/toolchain hashes/versions, ABI selection, host environment, CMake/make/autoconf prerequisites, exact source archives and config inputs. The NDK itself is separately licensed; verify any actual runtime inclusion.
- Native switches: `CFLAGS=-O2 -fPIC -ffunction-sections -fdata-sections`; `LDFLAGS=-Wl,--gc-sections -Wl,-z,max-page-size=16384`. Mbed TLS CMake invoked with Android toolchain, ABI/platform, Release, install prefix, testing/programs off and fatal warnings off. Exact source archive's library/CMakeLists.txt defaults USE_STATIC_MBEDTLS_LIBRARY ON, USE_SHARED_MBEDTLS_LIBRARY OFF; current recipe relies on these defaults. Confirm actual fresh CMake cache/output before claiming static linkage. LZO configure sets --disable-shared --enable-static; LZ4 make builds liblz4.a and uses lib headers.
- OpenVPN configure: `-DTARGET_ANDROID`, static library search prefix, PIE linkage, mbedtls crypto selection, LZO/LZ4 enabled, plugins/DCO/iproute2/SELinux/systemd/unit tests/auth-pam/down-root disabled, LIBCAPNG flags blank. Libraries explicitly requested: lzo2, lz4, mbedtls, mbedx509, mbedcrypto. Builds src/compat then src/openvpn/openvpn; LLVM strip writes final output.
- After configure, exact script modifies generated config.h by deleting four definitions: HAVE_LIBCAPNG; TARGET_LINUX 1; ENABLE_SITNL 1; ENABLE_FEATURE_TUN_PERSIST 1. Record this as a reproducible build modification, preserve pre/post generated config per ABI, applicable change notices, complete build and installation scripts. No hand-written source patch was invented by this audit.
- Script can return early when version stamp and all expected files exist. A stamp is not evidence that artifacts came from the pinned input hashes; for source/binary proof perform isolated clean build and capture actual command/toolchain logs, generated config.h, unstripped/stripped hashes, link map/object inventory and APK member hashes. Audit actual linker output and dependency closure; the recipe requests static linked libs but no built ELF is examined here.

## Real-input subset validation of offline source/notice builder

At baseline 52f821e, [tools/build_android_notice_candidate.py](https://github.com/hackahealth/TapikVPN/blob/52f821effab07dbbd5cc1846c17d315748e9ca67/tools/build_android_notice_candidate.py) Git blob `93b2e4f30751fc5622e1447e7b39006c3f46cc3f` was fetched and loaded in memory. All four exact archive bytes were retrieved afresh from official sources above, their SHA-256 matched the builder's pinned REQUIRED entries, and its actual `source_notices` function read all seven exact license member bytes and reproduced the hashes listed above. **4/4 real source archives PASS; 7/7 named notice entries PASS.** This is a real subset extraction/hash check, not a full candidate pack, not a compilation and not a signed APK test.

The known starter manifest currently pre-populates OpenVPN COPYING only. Add COPYRIGHT.GPL to the OpenVPN exact required/default notice paths in the builder and tests in subsequent controlled integration, rather than relying solely on operator memory. Include the two actual notice paths for OpenVPN in every operator-provided manifest now. The other three recipe tar inputs have correct exact paths in the builder.

## Remaining P0 evidence gates (not complete)

- [x] Exact four source input archives and all seven identified actual license members independently retrieved and verified against the recipe.
- [ ] Independently verify upstream OpenVPN release signature if required by release policy, and make the recipient-accessible exact source archives available under reviewed corresponding-source delivery method. A successful hash check is not a signature check or source delivery.
- [ ] Obtain actual clean build evidence for each intended ABI, generated config, link map, full object/runtime dependency closure, toolchain inputs, patches/config and installation/build instructions; match generated binaries to final signed APK.
- [ ] Review applicable GPLv2 corresponding-source requirements for the linked executable and source selection for Mbed TLS, LZO and other code. Include exact full original notices and GPL texts; review OpenVPN linking exceptions and scope. No conclusion that the whole TapikVPN app is GPL, nor that subprocess separation automatically resolves obligations.
- [ ] Add actual corresponding source and notices to a versioned candidate, confirm source access and notices in released binary, validate final archive/signature and obtain public release authorization. No prior binary re-upload or silent rewrite.

Only the source acquisition subgate is now supported by positive evidence. Broader Android release readiness stays blocked. No scripts, dependencies, notices, CI or binaries were changed in this documentation commit.
