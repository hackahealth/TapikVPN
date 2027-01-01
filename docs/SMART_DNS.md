# Bridge scoped Smart DNS (P0; issue #31)

Disabled by default. An administrator may configure the Smart DNS resolver for a
licensed, approved DNS provider (e.g. a provider that supports the selected DNS transport on port 53). No
provider addresses, account tokens, credentials or automatic discovery ship here.

In `bridge_server.json`, set `smart_dns` to an object containing
`domains` (1–128 exact domain suffixes, including each named domain) and
`servers` (1–4 public numeric DNS server IP addresses). Optional `transport`
selects `tcp` (default, including older policies) or `udp`. Remove the setting or
set it to null to disable it. A domain suffix includes its subdomains; use specific
names where possible. Do not put a public suffix or unrelated service in the list.
The example config is deliberately disabled. Invalid configuration is rejected
before modifying users or the policy on reload; the last valid config remains.

For direct TCP routes with a destination hostname matching the allowlist, the
Bridge queries configured servers only over the chosen DNS transport on port 53, resolves A and AAAA and
passes the resulting numeric public address to the ordinary connector. The other
domains retain their configured default system/DoH resolver. Explicit BLOCK and
upstream routes keep precedence. IP literals and a hostname known only via
packet sniffing are outside this feature. The end user's original application
hostname and end-to-end destination TLS are unchanged; do not disable
certificate validation. Both UDP/53 and TCP/53 are unencrypted and unauthenticated, so
use an authorized trusted provider and network path; this is not evidence of
DNS confidentiality or authenticated DNS. Non-public responses are rejected
even if global allow_private is enabled. No DNS settings on the OS are changed. UDP replies must match the configured
source IP/port, transaction ID and question. Only a matching truncated reply may
retry TCP, at the same approved resolver; both attempts share the query timeout.
A timeout or unrelated UDP packet cannot trigger TCP or default DNS fallback.

P0 direct UDP to allowlisted names is dropped (cannot fall back to system DNS);
this includes QUIC when it reaches this direct UDP relay. Applications may
choose TCP. Existing IP-literal, explicit upstream, and other DNS paths are
unchanged. Connections that are already open continue until closed.

Acceptance still required: real authorized provider supports the selected DNS transport, including TCP/53 on truncation, its returned
routes work from the intended Bridge egress, valid destination TLS is accepted
by the client and invalid TLS rejected, full real Bridge and desktop configuration
regression, UDP/QUIC coverage and a dedicated protected resolver option. No live
provider/network tests or deployment have been performed.

Local focused test: `python -m unittest discover -s tests -p test_smartdns.py`.
Fixture responses, mocked TCP streams and real loopback UDP/TCP sockets do not
connect to a public provider. Tests cover mismatched UDP source/transaction/question,
matching truncation retry on the same port/server, and timeout without fallback. Do not use provider credentials in committed test fixtures.

## Administrator controls

In Bridge desktop Control Panel, go to **Settings → Smart DNS (optional)**.
Enter comma-separated domain suffixes and public numeric provider IP addresses.
Select UDP or TCP and confirm provider authorization and transport support, then
enable/save; disable is explicit. This dialog reloads the latest configuration
and changes only the Smart DNS key; the other Settings save is independent.

CLI equivalents (replace example placeholders with an approved domain and DNS IP):

    python -m tapik_bridge.admin --config bridge_server.json smart-dns show
    python -m tapik_bridge.admin --config bridge_server.json smart-dns set --domain <domain> --server <IP> --transport udp --provider-approved
    python -m tapik_bridge.admin --config bridge_server.json smart-dns disable

Repeat --domain and --server as needed. The show command outputs only Smart DNS
configuration, not users/passwords or other settings. Invalid input does not
rewrite the file. The explicit provider-approved flag confirms operator approval;
TCP remains the backward-compatible default; UDP is an explicit operator choice.
It does not itself verify provider availability, compatibility, or authorization.

Focused config tests: `python -m unittest discover -s tests -p test_smartdns_admin.py`.
