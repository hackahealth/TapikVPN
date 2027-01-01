# TapikVPN development Rev.00 — integration checkpoint
Date: 2027-01-01. Development only; not a release or deployment.
Base: main 06e4c013022aff96d04a21e60306484a0eb55ccf.

## Intended connection selection
The future client should distinguish connection topology (via an authorized Bridge or independently) from the selected egress/profile. Bridge ordinary internet, Bridge selective Smart DNS, Bridge Tor or an explicitly authorized alternative provider, and independently selected Tor/authorized provider profiles are distinct choices. Independent Smart DNS is only applicable when the provider permits and authorizes the client's network/IP. Smart DNS is not a full VPN; neither Tor nor third-party availability is guaranteed. No silent failover or automatic use of anonymous third-party endpoints. User choice and provider terms must be explicit. New controls must be default-off and keep existing profiles working.

## Implemented laboratory increments
- #31: Bridge selective Smart DNS, admin GUI and CLI, approved numeric resolver, TCP/UDP DNS transport, strict response validation, existing upstream precedence. The lab does not constitute real provider acceptance. Direct scoped UDP application traffic is blocked; it is not a complete client-side mode-selector or direct client Smart DNS implementation. See SMART_DNS.md.
- #30: signed metadata-only TapikPool validation and POSIX cache; explicit Windows emergency launch for saved Tor/ WireGuard profiles; Android pure Kotlin emergency-policy tests; no Android runtime UI or service integration, preconnect fail-closed evidence, real Tor connectivity, Bridge Tor/alternative egress or live public pool acceptance yet. See emergency-pool.md.
- #29: bounded Site Check, optional private local history, Config Test preview and explicit authorized TCP/TLS probe; no authenticated tunnel assessment or GUI/periodic monitoring yet. See site-check.md.
- #32: opt-in signed-update verification and offline release signer pilot; local privacy-preserving issue draft/queue and explicit submission preview. No outbound GitHub reporting, Android signed-update path, full key rotation, persistent anti-rollback or release signing implementation; legacy update defaults unchanged. See tsls-signed-update-pilot.md.

Integrated from:
- Smart DNS: 0f70dfc2bd16ad21035642a599a3ec7819ed534c
- Emergency: 0a9cf55672f09822721e75543e2da6b83ee57f17
- Diagnostics: 4caf978f5ac79beb55df8dd1b16d992ea7d153f9
- Signed update: d430c163c9f579e4214fc7491d4b4661a7fa8210
- Issue reporter: e6aff6aba10915998a3efaf27d319430d2853901

## Validation
Integrated Python unittest discovery: 385 total, 368 passed, 17 skipped, zero failures (local laboratory). Baseline: 252 total, 235 passed, 17 skipped. Android policy-only JVM tests: 9 passed on isolated source branch with Kotlin 2.0.21; full Android build and platform validation pending. Cross-platform standard CI is requested on this integration branch. No real Shecan account, external provider connection, production Bridge, actual Windows/TUN startup, or device acceptance claimed.

## Remaining gate
Explicit unified Windows/Android topology and profile selection, approved Bridge alternative egress, licensed Smart DNS field test, safe preconnect kill switch and platform runtime acceptance, authorized public feed and offline behavior, signed update lifecycle and report delivery, diagnostics UI/history and installer/release packaging/signature/rollback, no secrets in distributed files. Do not merge to main or publish production updates merely because lab tests pass.
