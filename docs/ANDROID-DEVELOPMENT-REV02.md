# Android next-development integration (not public update)
Base candidate 4856951f2514253c745f08a2930e8055fb8b570e (Android 1.0.2 route picker plus corrected emulator harness and immutable published-candidate APK). This development branch retains that manifest/artifacts and source version number, but builds and tests fresh Android source; it must not be promoted as a release under the same version.

- SmartDNS profile inherit/on/off for a compatible TLS/MUX Bridge, exact acknowledgement, no fallback and validation before TUN; operator per-user grant required, not direct resolver or general VPN. 5 Kotlin JUnit and 7 actual cross-language TLS/MUX loopback cases reported in the source branch, no actual provider.
- Android scoped diagnostics policy/engine only: offline preview, explicit opt-in, bounded redacted site/endpoint probe. 11 JVM fixture tests reported; Activity/menu integration is still absent.
- TSLS signed metadata verifier/pure floor policy: strict schema and Ed25519, validated Python-generated fixtures. 6 Kotlin/JUnit methods and 22 Python fixture cases reported; runtime Android crypto provider, persistent trust floor and application wiring unverified.
- Existing Android 1.0.2 saved-route chooser/permission identity remains unchanged. Emergency lockdown activation still disabled.

Sources: 2f77425af0ebb1dd11ba9a1e54d7b0ca7d98fcb4; c368f9b7aaf62713ef7d6df9a1801e88cd521495; 9928b8f4f04269d5fa520f3dcae98485232438f3. Local metadata tests 7/7 passed after combined source patch, no package changes. Full combined Android SDK build, unit tests, signature and emulator checks pending. No external DNS/provider, device acceptance or public deployment asserted.
