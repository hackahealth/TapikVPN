# Android profile Smart DNS selection (P0)

The profile editor presents Bridge default, On and Off for the Tapik
transport. Existing profiles without the setting inherit the Bridge policy.
Explicit On/Off require Tapik with TLS and a compatible Bridge implementing
Smart DNS negotiation v1. The administrator must have enabled client choice
for the corresponding account; On also requires a configured authorized
resolver and domain allowlist. The Android client does not send provider
addresses or credentials and cannot change another session.

The authenticated CMD_PING and CMD_MUX responses must contain a matching
version-1 smart_dns acknowledgement and permission. An explicit choice never
falls back to legacy per-stream transport. The explicit MUX handshake is
required before establishing the Android VPN device. Unknown profile values,
other transports, TLS-off, missing or denied acknowledgement fail closed.
Changing a saved profile to a different protocol explicitly restores inherit.

Smart DNS applies only to traffic reaching a matching, direct named TCP route
on the Bridge; other protocols and intentional local bypass routes are
unchanged. Direct scoped UDP on the Bridge remains denied when Smart DNS is
active. No device-wide resolver settings are changed by this feature.
The actual Bridge/provider reachability, Android device TUN behavior and UI
appearance require separate tests; no real provider calls or APK deployment
are part of this package.
