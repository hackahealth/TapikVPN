# Rev.05 — explicit route choice and next-bundle development
2027-01-01. Base unified 6258f28c0ba2dc544cb4a49da5318f4bea553aaf (public release baseline 1.0.2). The owner requested one coordinated bundle and independently selectable Bridge SmartDNS vs direct SmartDNS. This is a development checkpoint, not a released binary.

- Server default policy: configured provider can default off/normal (new provider config) or on. Legacy absent policy preserves inherited-on until operator explicitly changes; per-account explicit on/off still requires grant and TLS/MUX ack. Changes revoke old streams/generations. Windows picker, Linux preflight and Android picker distinguish ordinary/default/Bridge SmartDNS and approved named egress; no automatic fallback or user bypass. Named egress UI is local SOCKS only.
- Android SmartDNS route selection is explicitly persisted separately from saved profile, tied to revision and permission, no stale fallback; direct Android policy/consent is isolated and runtime disabled. No Android direct route/whole-device leak claim.
- Windows standalone SmartDNS profile currently one explicit HTTPS HEAD verification (not VPN). Isolated direct authenticated local SOCKS5 app-mode engine supports scoped domain TCP443 with validated SNI and numeric public IP, no system setting changes; **not wired** into actual Windows UI/OS transition lifecycle yet. NRPT planning/recovery mock controller is present; production NRPT activation disabled until native tests. Do not portray either isolated module as full direct standalone mode. Source IP is visible in a direct connection.
- Linux per-profile opt-in and preflight TLS/MUX negotiation before OS changes; no actual provider/field.
- Offline diagnostics history summary; admin report review/export only (no external publication); TapikPool signed opaque-ID binding to explicitly approved saved profile and revision; runtime activation, durable mapping and provider acceptance pending.

Source tips:
d6bbdf320046f35d17cb6f1c9b0528c05c82e05e Linux
a28f0a6bdf498c14331d41ff3887cbcc4f8ad2e8 admin review
5104f190021984aba135b457b9ae1dd87912b3a8 pool binding
e4cca62c80690f44fc6f61eb4b3315f7bbf6acfe history summary
dfba37b21829818320abf8fb509586a659bed1ac direct Windows test UI
3f8bc97666558c07dfd9acc99e150ca5eda75e3e NRPT
94eb207f6db60bbc160c15d7a3926efbc113f830 Windows route picker
02b44a0e699d58bbd789213ec9ac9d25b853bb69 Android route picker
d017afdb288cab906cb19a127e6cc032e9657bbb provider default
6e3643487ca5e063aaa90a24e493616ab191d272 Android direct policy
9a16af35c54736263aa124e994190ef2cda964fc local direct proxy

Windows picker conflicts reconciled to preserve direct-test guard before named/normal startup, exclude both direct test and named egress in automatic ranking, and maintain separate profile fields. AST-based test fixture imports updated without weakening actual assertions; original TCP chunk timing test failed once and passed unchanged on repeat. Independent combined Python full regression: 621 tests total, 601 passed, 20 skipped, zero failures, 50.884s. Individual Android JVM/static evidence only until fresh SDK/emulator CI. Manifest and released artifacts unchanged; no real provider contacts.
