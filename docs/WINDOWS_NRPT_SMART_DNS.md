# Windows NRPT scoped Smart DNS: lab transaction and native acceptance gate

The Windows Name Resolution Policy Table (NRPT) can direct specific namespaces
to particular name servers. This could provide an independent direct DNS mode
for Windows DNS API consumers without rewriting default interface DNS. It is
not a VPN or protection mechanism and cannot impose policies on applications
using their own DNS (for example, DoH). The source IP remains visible and the
provider must independently approve the direct device/source IP.

## Implemented here

- A plan for the separately approved direct profile: unique random lease
  ownership token, exact FQDN plus dot-prefixed child suffix for each approved
  domain, vetted public numeric resolvers. No catch-all, default DNS setting,
  GPO modification, arbitrary commands or global NRPT changes. NRPT does
  not expose an explicit TCP-only server transport setting, so a plan rejects
  a TCP-only Smart DNS profile.
- A **read-only** native PowerShell snapshot of local and effective NRPT
  rules and existing global fallback/DirectAccess settings. Any malformed or
  uncertain result is denied. Preflight conservatively refuses **all** existing
  local/effective rules (including unrelated foreign/enterprise policy) and
  any non-disabled or unknown global fallback/DirectAccess state. It does
  not modify those settings. A native snapshot is not proof of direct egress.
- A mock-only transaction/recovery controller: exclusive journal creation
  before fixture mutation, fsync, unique matching DisplayName and Comment,
  exact namespaces and servers, GUID-shaped rule ID, effective policy readback,
  idempotent rollback and retained journal on uncertain cleanup. Recovery
  never removes by namespace alone, wildcard marker, or guessed ID.
  It leaves unrelated foreign rules untouched.
- **Native activation always refuses.** No Add/Remove PowerShell mutation
  backend, UI activation, startup hook, scheduled task or auto-start exists
  in this package. All tests use the isolated fixture backend. The journal
  implementation is laboratory proof of transaction logic, not an independent
  Windows crash-recovery service or protection guarantee.

## Required native acceptance before activation

1. Confirm the precise NRPT native cmdlet schema, namespace/apex/suffix
   behavior and effective policy precedence on supported Windows versions,
   on a disposable test machine. Ensure the journal resides in a protected
   app-owned directory with appropriate Windows ACLs and an interprocess lock.
2. Use synthetic domains and a loopback test DNS fixture on an isolated
   Windows host. Verify only the approved names hit the selected DNS server,
   normal unrelated names remain on ordinary DNS, and query failure,
   timeout/NXDOMAIN, LLMNR/NetBIOS, DNS cache, GPO and resolver-specific behavior
   cannot unexpectedly route scoped queries elsewhere. Test independently
   configured browser DoH as a documented non-platform bypass, not as protected.
   If the platform cannot satisfy the intended fail-closed scope, leave activation
   unavailable; do not change global fallback policy to force the result.
3. Native mutation must compare-and-remove exactly the recorded owned rule
   atomically and verify effective cleanup. Simulate sudden app crash,
   OS reboot, helper failure, access denial, partial add, GPO reload, journal
   corruption and foreign policy changes. Independent recovery must be tested
   before release, including preventing persistent rules from applying before
   recovery after reboot; journaling plus next-app-launch cleanup is insufficient.
4. Enforce actual disconnected/protection-clear state, per-attempt direct
   client/source-IP entitlement and no privacy claim. Coordinate all client
   VPN/protection transitions, including external/unknown VPN detection,
   cancellation and clean exit without ever lowering network protection.
   Browser/app certificate validation remains unchanged.

## Application-only alternative

A localhost-only CONNECT/SOCKS route can be a useful later independent
application mode without persistent OS DNS changes, but it is not the
one-shot HTTPS connector. It would need an explicitly launched authenticated
loopback listener, approved named port-443 targets only, validated numeric
answers and strict TLS ClientHello/SNI match (fail closed for IP literals,
unknown/ECH or mismatched SNI), TLS pass-through to preserve the application's
normal certificate validation, no default DNS or alternate route, and
continuous coordinated cancellation when protection/network state changes.
It cannot claim to validate the application's certificate logic or
encrypted HTTP Host itself. A long-lived relay must be tested against
concurrent protection transitions; the current one-shot state guard and
bounded request lock do not establish that. No application proxy or general
direct-client connection is activated in this release.

## Microsoft reference and test

- [NRPT namespaces and matching](https://learn.microsoft.com/windows-server/networking/dns/name-resolution-policy-table)
- [Add rule](https://learn.microsoft.com/powershell/module/dnsclient/add-dnsclientnrptrule)
- [Get local rules](https://learn.microsoft.com/powershell/module/dnsclient/get-dnsclientnrptrule)
- [Get effective policy](https://learn.microsoft.com/powershell/module/dnsclient/get-dnsclientnrptpolicy)
- [Remove rule by identity](https://learn.microsoft.com/powershell/module/dnsclient/remove-dnsclientnrptrule)
- [Global fallback modes](https://learn.microsoft.com/powershell/module/dnsclient/set-dnsclientnrptglobal)
- [Windows name resolution sequence and timeout fallback](https://learn.microsoft.com/windows/security/operating-system-security/network-security/vpn/vpn-name-resolution)
- [Windows DNS API consumers and VPN profile NRPT limits](https://learn.microsoft.com/windows/client-management/mdm/vpnv2-profile-xsd)

Focused fixture tests: `python -m unittest discover -s tests -p test_windows_nrpt_smartdns.py`.
No actual Windows mutation, DNS provider, public network, recovery daemon,
release or deployment was exercised.
