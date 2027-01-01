# TapikVPN — user-visible feature acceptance, 2 January 2027

This is a scoped source review of development baseline
`f6626d7703d34102ff7d497222ba8921569f9c41`, not a public release.
The public download/update manifest remains **1.0.2** for Bridge, Windows,
Android and Linux; Chrome downloads are version 1.0.0. Features in this
table may be unavailable in these public packages.

| Area | Candidate implementation | Not accepted yet |
|---|---|---|
| Bridge account / quotas / permissions | The local manager shows configured validity, usage, named routes and service group counts. Authenticated TLS replies include account-only quota, expiry, remaining days and permitted route catalog. Strict route allowlists deny missing or unavailable selections. [Details](bridge-connection-options.md). | Real operator GUI on Windows/Linux; production quota and permission enforcement under field load; health of provider bindings. |
| Shecan on Bridge | Named operator-authorized resolver, selected suffixes, explicit account permission. Authenticated provider label is operator-declared only; no credentials or resolver addresses are returned. Android chooser can show the declared Shecan label with the permission guard, not proof of effective DNS or health. | Subscription/egress IP entitlement and live resolver tests. No claim of identity independent of the operator or universal DNS coverage. |
| Windows | Account dialog and administratively granted per-service groups; separate application-only Direct Smart DNS / HTTPS test, local runtime proxy and configured named routes. [Service routing](windows-service-routing.md). | Actual desktop and live provider acceptance; standalone Smart DNS is not whole-device VPN. |
| Android | Authenticated account catalog, explicit ordinary/Smart DNS Bridge choices, separately granted named destinations, service policies, saved consent. Laboratory build/TLS/chooser on API 26/29/33. | Standalone direct Shecan remains hard-disabled; no live provider or whole-device acceptance. [Direct Smart DNS pilot](android-direct-smart-dns-pilot.md). Actual APK/source/license correspondence and current-release signing/package still open. |
| Linux | GUI and CLI support account choices, Smart DNS via Bridge and per-service mode. The scoped application-only direct proxy/test mode is documented separately. [GUI](linux-gui.md). | No full standalone system DNS/VPN mode implied; desktop/provider/live network checks remain. |
| Chrome | Multiple profiles, HTTPS/SOCKS companion, app/browser scoped groups, kill switch. Authenticated Linux companion can stage service policy for next explicit connection. | Direct Chrome Shecan unsupported, explicit on/off DNS requests fail closed without an acknowledgement; actual MV3 lifecycle and network acceptance remain. [Chrome limitations](../chrome-extension/README.md). |
| Tor/OpenVPN/subscriptions | Named TCP route via existing authorized loopback SOCKS service; staged/validated intake for operator-approved OpenVPN and external subscription runtime. | No automatic raw OpenVPN execution or unapproved public runtime activation; tested actual upstream exit, OS lifecycle and UDP coverage are open. [OpenVPN](openvpn-egress-sidecar.md), [subscriptions](subscription-intake.md). |
| Issue reporting / attribution | User report dialogs and scoped administrator review; original MIT and third-party source notices. | Live GitHub API delivery/authorization and final corresponding Android source bundle/notice review. |
| Aggregate Bridge activity | Proposed optional aggregate, anonymous heartbeat (#35), no covert enrollment or master bridge. | No deployed telemetry or remote disable claim. |

Prior exact product candidate `4bb87c1` had five successful CI runs
(Python, Android isolated, Linux, Windows certificate, Windows tunnel);
Android tests used disposable signing and produced no public APK.
Later source-audit commit `f6626d7` has successful Python regression but is
not itself independent proof of installed products. The R2 desktop ZIP is a
source bootstrap package, not a standalone EXE/MSI/DEB, and not production
installation evidence. Do not infer that a provider works, all traffic is
protected, or censorship is impossible from these laboratory results.

Acceptance requires a finite operator-approved installation and route
matrix on each target platform: accurate account/quota/expiry disclosure,
permission denial/revocation, selected-service scope, no unapproved fallback,
DNS/IP/UDP behavior for the particular transport, configured-provider
reachability, restart/recovery and rollback. Report failures honestly and keep
the existing public update channel unchanged until the new candidate is approved.
