# Windows standalone Smart DNS profile (P0 — single HTTPS test only)

The Windows profile editor now offers a **Direct Smart DNS (HTTPS test only)**
profile alongside Tapik Bridge. For an administrator-configured provider
named Shecan/Shekan/شکن, the independent profile displays
**شکن مستقیم (بدون بریج)**. Otherwise the generic direct Smart DNS label
and optional operator-provided display name are used. Bridge Smart DNS
(شکن از طریق بریج if that provider is configured on the Bridge) remains
a separate Bridge-admin choice. The client does not infer or discover a
provider's identity/address.

## What is usable

1. Add and save a direct profile with a label, authorized domain suffixes,
   approved public numeric DNS resolver addresses, UDP or TCP DNS transport,
   explicit independent provider authorization and source-IP visibility
   acknowledgement. No Bridge credentials are copied.
2. Select the direct profile manually. The power control is labeled as a
   single HTTPS test, not a connection or VPN. Choose one approved hostname;
   explicitly confirm the current direct device/source-IP subscription,
   absence of other protection/VPN, visible source IP, and the test itself.
3. Tapik performs a single scoped `HEAD /` through the standalone Smart DNS
   connector. It resolves only via the authorized resolver, dials a public
   numeric candidate with the original TLS server hostname and verified
   certificate, sends Host with that hostname, and reports HTTP status.
   It never follows a redirect, changes OS DNS/routes/proxy/firewall, starts
   TUN, exposes a listener, launches a background connection, or treats a DNS
   response or HTTP status as an active VPN connection.

This is **not yet a standalone general traffic or whole-device Smart DNS
connection**. No normal or emergency VPN startup path is used. Auto profile
selection excludes direct profiles. Provider registration, actual source IP
and reachability need independent confirmation; no real provider was used
during development.

## Guard and release limits

Actual client active/connect/disconnect/quit/worker/process/proxy state,
Kill Switch and anti-leak managers, recovery files, and an enabled Kill Switch
preference must be safe. A read-only PowerShell snapshot checks default
routes use physical adapters only, no active virtual adapter or configured
VPN session, no Tapik protection rules or outbound-default block, and no
user proxy/PAC/autodetect setting. Any unavailable, malformed or uncertain
result denies the operation. The single test reserves the GUI operation and
serializes with network restore/cleanup; app transitions and automatic
connection are refused while reserved. The connector repeats state checks
at DNS, TLS and HTTP boundaries. No protection is disabled; a failed test
never enters normal VPN teardown or automatic network diagnostics.

Windows software-only checks cannot prove absence of every foreign WFP VPN,
hardware tunnel or NAT source-IP change. The explicit operator confirmation
is additional, not a substitute for those checks. Strict guards may refuse a
valid direct network (for example an active virtual switch, missing OS cmdlet,
or unknown firewall policy). Do not advise weakening protection to make a
test pass. No actual Windows GUI/PowerShell or provider test is claimed;
AST-extracted GUI behavior, mocked state-reader decisions, profile validation,
and the standalone real loopback TLS connector are the evidence.

## Further Android and Windows integration

A general local app proxy would require a separately enabled loopback-only
listener, per-connection hostname allowlist, validated numeric addresses,
TLS-origin preservation, explicit app proxy selection, no IP-literal or
unscoped fallback and enforceable cancellation before VPN/protection changes.
The browser/application must validate TLS normally; do not install a CA or
intercept HTTPS. A Windows domain-specific OS NRPT approach must first prove
conflicting policy detection, owned-rule identity, idempotent add/remove,
crash recovery, Windows route/protection checks and rollback before activation;
never rewrite default DNS or bypass Kill Switch.

Android has no comparable app-owned per-domain resolver policy exposed to
ordinary apps. An intentionally scoped DNS-only VpnService would require
user VPN consent, capture only DNS flows, an explicit direct egress path
and protected sockets, conflict/Always-on/lockdown checks, a deterministic
non-DNS policy, per-domain provider authorization, fail-closed resolver and
lifecycle tests, no simultaneous encrypted VPN claim, no silent direct
fallback or system DNS mutation. A user-configured Private DNS handoff is
only possible if the authorized provider supports the required authenticated
DoT hostname; a global Private DNS setting is not a per-domain policy.
Do not advertise either as complete before real Android device testing.

Focused local tests:
`python -m unittest discover -s tests -p test_windows_direct_smartdns.py`.
