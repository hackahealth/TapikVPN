# Bridge Manager Quick Start

The new Quick Start tab (راه‌اندازی سریع) opens on new empty installations; existing installations retain Overview as their first screen. It separates configuration, account authorization and the subsequent real connection check. No click automatically installs software, starts a provider, changes a firewall, or modifies host networking.

1. Review TLS and listening port in Settings. A recent Bridge heartbeat is not proof of public reachability.
2. Register a pre-existing authorized local Tor/SOCKS/isolated OpenVPN sidecar. Registration is a local configuration operation only and grants access to nobody.
3. Optionally configure the operator-authorized Smart DNS/Shecan policy and review exact resolver scope.
4. Create a basic account: generated password, quota (0 unlimited), lifetime (0 no expiry), concurrent device limit (0 unlimited). Review before save. The account starts on the existing Bridge default, with no newly granted named routes or Smart DNS choice. Copy the saved password privately. Undo only if the config has not since changed; conflicting edits are refused.
5. Select a user and review route permissions, including any service-policy revocations. Named selections are separate from existing default/legacy routing. This does not imply provider health or that a user has connected.
6. Configure optional domain service groups and grant only approved options.

Existing Users, Settings, Routing, Doctor, and other advanced screens remain available. The setup tab does not claim that a provider's internet/TLS path has been tested. After save, test an authorized client separately.

### Provider file review

**OpenVPN file preview** accepts a local owned profile, showing only safe metadata. POSIX can privately stage a reviewed pending file, with exact canonical-byte review enforced by the intake helper. Windows remains preview only; no pending credential copy is created there. A separately activated, operator-verified, fail-closed local sidecar can then be registered after a distinct confirmation and reviewed config save. The Bridge does not start the OpenVPN binary or test external provider reachability.

**Authorized subscription preview** accepts a secure locally selected plain/base64/JSON export where the helper supports secure file reads. The operator supplies a non-secret authorization record, basis and validity. Approval requires the exact reviewed bytes and current authorization. Metadata review itself remains non-activating. After approval, the separate **Review private sidecar handoff** dialog lets an operator select one reviewed item, attest isolation, provide an independently verified literal endpoint IP and loopback TCP port, preview exact handoff details and write a credential-bearing candidate to a private existing directory (POSIX only, no overwrite). It never starts a process, registers routes or grants access; no automatic endpoint discovery, fetching or connection occurs. Unsupported secure-file platforms show the limitation instead of falling back to an unprotected copy.

Service-group configuration also offers an explicit opt-in for hostname-bound direct UDP on the supporting runtime; default remains off. Named TCP-only routes and raw IP destinations are not implicitly allowed.
