# Bridge Manager Quick Start

The new Quick Start tab (راه‌اندازی سریع) opens on new empty installations; existing installations retain Overview as their first screen. It separates configuration, account authorization and the subsequent real connection check. No click automatically installs software, starts a provider, changes a firewall, or modifies host networking.

1. Review TLS and listening port in Settings. A recent Bridge heartbeat is not proof of public reachability.
2. Register a pre-existing authorized local Tor/SOCKS/isolated OpenVPN sidecar. Registration is a local configuration operation only and grants access to nobody.
3. Optionally configure the operator-authorized Smart DNS/Shecan policy and review exact resolver scope.
4. Create a basic account: generated password, quota (0 unlimited), lifetime (0 no expiry), concurrent device limit (0 unlimited). Review before save. The account starts on the existing Bridge default, with no newly granted named routes or Smart DNS choice. Copy the saved password privately. Undo only if the config has not since changed; conflicting edits are refused.
5. Select a user and review route permissions, including any service-policy revocations. Named selections are separate from existing default/legacy routing. This does not imply provider health or that a user has connected.
6. Configure optional domain service groups and grant only approved options.

Existing Users, Settings, Routing, Doctor, and other advanced screens remain available. The setup tab does not claim that a provider's internet/TLS path has been tested. After save, test an authorized client separately.
