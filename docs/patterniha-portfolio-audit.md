# Patterniha portfolio audit — January 1, 2027

Mission: free, secure and resilient access to AI for everyone. This audit inventories the 32 public repositories returned by GitHub repository search (`user:patterniha fork:true`); README and license file headings were read where available. It distinguishes actual compatibility work from research. No live provider, CDN scan, external network routing, or WAN performance test was performed. The presence of a GitHub license is not proof of authorization to use third-party relays, nor does the following inventory replace full license review before any copying/bundling.

| Repository | Observed license or evidence | Decision for TapikVPN |
| --- | --- | --- |
| [Free-Configs](https://github.com/patterniha/Free-Configs) | MIT | Implemented offline mixed-export review and authorized candidate handoff. No credentials or endpoints bundled. |
| [domain-list-community](https://github.com/patterniha/domain-list-community) | MIT (V2Ray, 2018–2019) | Implemented [offline category-list review](domain-list-intake.md) for service groups; preserves exact vs suffix semantics, rejects unsupported rules, no automatic policy/grant changes. |
| [PattN](https://github.com/patterniha/PattN) | GPL-3.0 | External runtime target; standard local SOCKS app adapter implemented, actual runtime acceptance pending. |
| [PattNG](https://github.com/patterniha/PattNG) | GPL-3.0 | Reference Android UX and external runtime; device interoperability still needs dedicated acceptance. |
| [Serverless-for-Iran](https://github.com/patterniha/Serverless-for-Iran) | GPL-3.0 | Independent runtime research only; direct access retains original IP and fails for full destination IP blocks and foreign restrictions. |
| [Xray-core](https://github.com/patterniha/Xray-core) | MPL-2.0 | External compatibility candidate; versioned independent runtime, not vendored. |
| [AndroidLibXrayLite](https://github.com/patterniha/AndroidLibXrayLite) | LGPL-3.0 | Candidate for native Android runtime integration after dependency, binary redistribution and device review. |
| [Aether](https://github.com/patterniha/Aether) | AGPL-3.0 | External WARP/MASQUE runtime candidate; compatibility via standard local SOCKS where available, terms and real connectivity unverified. No AGPL code copied. |
| [dnstt](https://github.com/patterniha/dnstt) | CC0-1.0 in COPYING | Research as a separately configured authorized DNS transport; capacity, latency, DNS privacy and deployment acceptance required. |
| [slipstream](https://github.com/patterniha/slipstream) | Apache-2.0 | Research authorized DNS transport, independent runtime evaluation only. Do not claim that QUIC multipath is fast on blocked networks without measurements. |
| [QQ-Tunnel](https://github.com/patterniha/QQ-Tunnel) | GPL-3.0 | Experimental DNS-carried UDP; no production integration or wide endpoint scanning. |
| [QS-Tunnel](https://github.com/patterniha/QS-Tunnel) | GPL-3.0 | Research only; raw address spoofing is not compatible with TapikVPN's current trustworthy, ordinary nonprivileged application transport. |
| [MITM-DomainFronting](https://github.com/patterniha/MITM-DomainFronting) | GPL-3.0 | Excluded from production: local CA and HTTPS plaintext interception. |
| [MMDF](https://github.com/patterniha/MMDF) | license not confirmed | Earlier MITM concept; no copying, no trusted-root installation. |
| [SNI-Spoofing](https://github.com/patterniha/SNI-Spoofing) | GPL-3.0 | Packet-level research, no privileged injection or driver in current increment. |
| [gfw_resist_tcp_proxy](https://github.com/patterniha/gfw_resist_tcp_proxy) | GPL-3.0 | Experimental abnormal TCP behavior/root prerequisites; excluded from normal production client. |
| [paqet](https://github.com/patterniha/paqet) | MIT | Packet-level proxy in active development; separate security/privilege review before any authorized test. Not a stable dependency. |
| [phantun](https://github.com/patterniha/phantun) | Apache-2.0 file; other terms review | Research external UDP transport; no raw network/host changes in current release. |
| [utls](https://github.com/patterniha/utls) | Go Authors BSD-style notice; exact module review required | Review compatibility, TLS trust and maintenance if a separate Go runtime is later needed; not a Python/Android drop-in. |
| [cf-scanner](https://github.com/patterniha/cf-scanner) | MIT | Design reference for bounded health checks on specifically operator-authorized endpoints only. No indiscriminate CDN probing; existing diagnostics already cover bounded testing. |
| [BPB-Worker-Panel](https://github.com/patterniha/BPB-Worker-Panel) | GPL-3.0 | Review panel UX and deployment documentation; preserve distinct license and prefer existing Tapik Worker, authorized account/domain and verifiable TLS. No code copied. |
| [Cloudflare-vless-trojan](https://github.com/patterniha/Cloudflare-vless-trojan) | license not located | Research only; no downloaded scripts or arbitrary remote endpoints. |
| [edgetunnel](https://github.com/patterniha/edgetunnel) | GPL-2.0 text; scope review | Worker/Pages management UX reference only; no direct reuse. |
| [cfnew](https://github.com/patterniha/cfnew) | license not located | Deployment reference only; no new dependency. |
| [RVG](https://github.com/patterniha/RVG) | custom license; not MIT | Multi-protocol panel UX reference; do not copy under MIT without permission/license review. |
| [Z-E-U-S](https://github.com/patterniha/Z-E-U-S) | personal non-commercial terms | Exclude code use in TAPIK; independent design only. |
| [Xray-docs-next](https://github.com/patterniha/Xray-docs-next) | CC BY-SA 4.0 | Technical reference, not bundled code. |
| [Xray-examples](https://github.com/patterniha/Xray-examples) | CC BY-SA 4.0 | Technical reference; no copying sample configs. |
| [MMKV](https://github.com/patterniha/MMKV) | license not confirmed from inspected paths | General key-value storage; no immediate need, retain current platform credential storage. |
| [lua-resty-base-encoding](https://github.com/patterniha/lua-resty-base-encoding) | MIT | Irrelevant to current Python/Kotlin/Worker architecture. |
| [tun2socks-helps](https://github.com/patterniha/tun2socks-helps) | README/license not located | No justified reuse; existing Android HEV runtime and separate TUN paths retained. |
| [bug-test](https://github.com/patterniha/bug-test) | README/license not located | No justified product dependency. |

## Acceptance gates for subsequent selected sources

1. Prefer stable documented interfaces instead of a fork-specific custom engine. External runtimes are opt-in, separately approved, verified and operated; no silent fallback. Establish protocol, license, platform, version and a test in an isolated environment first.
2. Service groups are neutral domain metadata: verify source revision and exact category scope, review changes, retain existing explicit per-account route authorization. Never silently widen a full-domain rule into a wildcard suffix. No automatic external connection.
3. DNS-based emergency paths and WARP/MASQUE are separate candidates. Measure latency, throughput, failures, DNS/IPv6 leak behavior and operational restrictions in a user-authorized test; no promise of connection during total Internet shutdown.
4. No root CA installation, forced TLS interception or unreviewed privileged packet injection. Do not rely on anonymous upstream credentials or provider relays without authorization. Do not use an informational repository review to claim release acceptance.
5. For any actually adopted project, README Credits, THIRD_PARTY.md, source headers and full required notices must accurately state what was used and the exact version. No attribution for invented usage; research is listed separately.
