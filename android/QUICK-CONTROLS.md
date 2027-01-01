# Android Quick Settings control (development #40)

The UX inspiration is the open-source Behno-VPN project, [commit 008ff2c6457c4e3d416b35d1ec0a1d75898b53f2](https://github.com/Behnam-Bashiri/Behno-VPN/commit/008ff2c6457c4e3d416b35d1ec0a1d75898b53f2). Android code here independently implements a smaller control surface; it does not port Behno's background profile-start shortcut or TLS session reuse.

- Choose Quick Settings control in the app menu, or add the tile manually from Android's tile editor. The app requests system tile addition only when the user presses Add tile.
- When disconnected, tap opens MainActivity. Connection still requires the normal Connect flow, VPN permission, saved-profile and revision-bound route consent, and negotiated policy checks.
- A connected tile offers disconnection only for the captured local service generation. A stale notification or a tap delayed by lock-screen unlocking cannot disconnect a replacement generation. While authenticating, the tile is unavailable and cancellation remains in the ordinary app or existing notification. Notification disconnection uses an immutable generation-specific PendingIntent; old intents are retired and canceled.
- The tile is protected by Android's system-only tile binding permission. The VPN service remains non-exported with BIND_VPN_SERVICE.
- Existing foreground notification behavior, Always-on/lockdown, transport and route policies are preserved. No standalone reconnect notification is posted; if notification permission is denied, the tile remains independent of notification visibility.
- Android device/OS-version acceptance still required: add tile, unlock, active/inactive/error display, permission denied, stale notification, kill/restart, lockdown, and actual disconnect. JVM/static checks are not a phone acceptance result.
