# Downstream review: Behno-VPN (bridge/server)

Reference:
- shared baseline: TapikVPN 1.0.1 commit `06e4c013022aff96d04a21e60306484a0eb55ccf`;
- downstream reviewed: [Behno-VPN 008ff2c6](https://github.com/Behnam-Bashiri/Behno-VPN/commit/008ff2c6457c4e3d416b35d1ec0a1d75898b53f2), 14 commits ahead of shared baseline, 264 changed entries;
- current TapikVPN reviewed: `23768016245502ae3b0c947dcd58d0a049d0cb58` (1.0.6 source), 179 commits ahead of shared baseline, 294 changed entries.
These are separate comparisons to the shared base, not a direct count of unique features.

Adopted: the small compatibility adaptation for legacy `cryptography` UTC properties
in `tapik_bridge/auto_cert.py` from [8697f6d](https://github.com/Behnam-Bashiri/Behno-VPN/commit/8697f6ddd41a64867a52bcffa105bc31f2947598)
and [6d10dba](https://github.com/Behnam-Bashiri/Behno-VPN/commit/6d10dba59ccde2f7d63684a8d2ddc7ca39deb2e2).
Retain SAN/key/validity and modern TLS checks. No CA or network operation added.
MIT license retained; downstream license notice identifies Copyright (c) 2026 yaghoob tayyebi.

Not adopted wholesale:
- [1e6256a](https://github.com/Behnam-Bashiri/Behno-VPN/commit/1e6256a0c0a3c13b006afdd3fd7ad998aed73bbb)
  adds a web admin panel and resource history, purchase/renewal, receipt and payment workflows.
- [4249298](https://github.com/Behnam-Bashiri/Behno-VPN/commit/424929827b70c1f623ced944ba8e43404138fd45)
  adds phone/password enrollment, Telegram workflows and mobile profile delivery.
  Good product concepts, but its standalone JSON writer does not integrate Tapik's newer
  service/route policy validation and account revocation model; mobile profile export lacks the newer named-only provisioning boundary.
  A future web/phone administration layer should use a supported server-side service API,
  scoped role assignments, audit, token expiry, account lifecycle and robust rate limiting.
  No third-party bot, payment, credentials, server or external services are imported.
- [fba1341](https://github.com/Behnam-Bashiri/Behno-VPN/commit/fba134164faa474795732ee7359664cbff2ca7ba)
  adds bounded peer readiness wait and a separate inbound OpenVPN service.
  Keep Tapik's native ingress restrictions and isolated outbound sidecar: the independent
  inbound service does not enforce our current named-only/service ACLs or newer usage controls.
  Do not install it or issue profiles through it as-is.

Bounded adaptation from fba1341: `admin wg-conf USER --wait 6 --host HOST` waits only
for newly generated local peer plus a fresh current Bridge-ready snapshot. It
rechecks current account/expiry/quota/named-only policy, rejects stale readiness,
and emits no credential while waiting or refused. This is local administrator
export, not a new public authentication endpoint or a client connectivity test.
Tapik additionally avoids issuing WireGuard credentials before the current helper
process and peer configuration are ready, and removes deleted-account keys when
the Bridge observes the deletion. Existing disabled accounts retain their keys;
remote native ingress still independently enforces its authorization checks.
