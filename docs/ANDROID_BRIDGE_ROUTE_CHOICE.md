# Android saved-route Smart DNS choices

The saved-route picker now exposes three distinct choices for a complete native
Tapik Bridge profile using TLS:

1. **Bridge default (server policy)**: request inherit, which preserves the
   existing server-default negotiation, including older compatible servers.
2. **Ordinary Bridge (Smart DNS off)**: explicitly request off. The authenticated
   Bridge must acknowledge the requested mode and the administrator must grant
   client choice.
3. **Bridge Smart DNS on**: explicitly request the server-configured provider
   (for example Shecan). The authenticated Bridge must acknowledge on,
   administrator permission, and configured provider. The client is not told
   a verified provider identity by the existing protocol and does not claim
   the configured provider is necessarily Shecan.

The choices are shown when the saved profile is locally eligible; remote permission
and configuration are not asserted until the existing authenticated negotiation.
Explicit modes fail closed if the server does not support or acknowledge the
choice. The existing pure `BridgeSmartDnsChoice` gate denies legacy fallback for
explicit on/off. Other saved Bridge transports and independent Tor remain separate.
Direct Smart DNS without a Bridge is an **informational unavailable** entry;
the Android direct runtime is not implemented and selecting it never changes
network settings or starts a connection.

Selecting a variant requires explicit confirmation and only persists the selected
profile ID and a bounded, strict version/revision/mode marker in existing private
preferences. The stored revision is the SHA-256 identity of the exact saved profile;
raw profile credentials are not duplicated. The profile editor's own Smart DNS
value is not changed. Selecting the profile card explicitly returns to its saved
editor preference. A changed/deleted profile, malformed marker, unsupported
transport or failed persistence invalidates the marker, instead of falling back
silently. A permission callback binds the saved revision and effective mode;
denied, changed or consumed authorization cannot start a later attempt. Both
explicit service startup and system/Always-on restart revalidate the persisted
selection. An existing Android Always-on VPN can independently reconnect the
confirmed saved route; route selection itself never invokes connection or VPN
permission. The connected/attempting label reflects the actual session mode.

No new protocol, public config feed, direct DNS path, emergency connection mode,
provider verification or remote policy modification is introduced by this picker.
The current scope is source integration and policy tests; actual Android Gradle,
profile persistence and UI/device acceptance remain required before release.

Local checks:

- Seven new Kotlin route-policy tests plus seven prior saved-route tests passed
  against the standalone JVM compiler; the tests use synthetic identities only.
- Source contract tests validate menu labels, explicit confirmation, unchanged
  editor, revision/mode-bound consent and explicit/Always-on service guard:
  `python3 -m unittest tests.test_android_bridge_route_choice`.
- The emulator fresh-install smoke continues to refuse a route when no supported
  profile exists and additionally asserts the direct unavailable explanation.
  It does not create an account or connect to any endpoint.
