# Bridge scoped Smart DNS (P0; issue #31)

Disabled by default. An administrator may configure the Smart DNS resolver for a
licensed, approved DNS provider (e.g. a provider that supports the selected DNS transport on port 53). No
provider addresses, account tokens, credentials or automatic discovery ship here.

In `bridge_server.json`, set `smart_dns` to an object containing
`domains` (1–128 exact domain suffixes, including each named domain) and
`servers` (1–4 public numeric DNS server IP addresses). Optional `transport`
selects `tcp` (default, including older policies) or `udp`. Optional `default_mode`
is `off` (normal resolver, available Smart DNS only when an authorized client
opts in) or `on` (inherit Smart DNS). Older policies without this field preserve
legacy inherited Smart DNS. New provider configurations through GUI/CLI default
to `off`. Remove the setting or set it to null to disable provider availability. A domain suffix includes its subdomains; use specific
names where possible. Do not put a public suffix or unrelated service in the list.
The example config is deliberately disabled. Invalid configuration is rejected
before modifying users or the policy on reload; the last valid config remains.

When Smart DNS is selected by the Bridge default or an authorized client,
for direct TCP routes with a destination hostname matching the allowlist, the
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

With Smart DNS selected, P0 direct UDP to allowlisted names is dropped (cannot fall back to system DNS);
this includes QUIC when it reaches this direct UDP relay. Applications may
choose TCP. Existing IP-literal, explicit upstream, and other DNS paths are
unchanged. A provider/domain/transport/default policy change disconnects existing
sessions and streams to renegotiate against current policy; old UDP caches and
stale negotiation generations are not reused. Unrelated configuration changes
do not trigger a Smart DNS generation change.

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
configure/save; disable is explicit. Select the Bridge default independently
of provider availability: off = normal, on = Smart DNS; legacy preserves the
existing default until explicitly changed. This dialog reloads the latest configuration
and changes only the Smart DNS key; the other Settings save is independent.

CLI equivalents (replace example placeholders with an approved domain and DNS IP):

    python -m tapik_bridge.admin --config bridge_server.json smart-dns show
    python -m tapik_bridge.admin --config bridge_server.json smart-dns set --domain <domain> --server <IP> --transport udp --default off --provider-approved
    python -m tapik_bridge.admin --config bridge_server.json smart-dns default on
    python -m tapik_bridge.admin --config bridge_server.json smart-dns default off
    python -m tapik_bridge.admin --config bridge_server.json smart-dns disable

Repeat --domain and --server as needed. The show command outputs only Smart DNS
configuration, not users/passwords or other settings. Invalid input does not
rewrite the file. The explicit provider-approved flag confirms operator approval;
TCP remains the backward-compatible default; UDP is an explicit operator choice.
It does not itself verify provider availability, compatibility, or authorization.
Omitting `--default` retains an existing valid explicit or legacy default; a
new configured provider starts with off. The `default` command changes only
selection, not the configured provider. Invalid mode or missing provider is refused.

Focused config tests: `python -m unittest discover -s tests -p test_smartdns_admin.py`.

## Authenticated client session choice (optional)

The administrator first configures an authorized scoped provider using the
existing Smart DNS settings. Inherit follows the Bridge default. With off,
old/ungranted clients use ordinary system/DoH DNS; earlier policies with no
explicit default preserve legacy behavior. An operator may additionally permit a particular
account to choose Smart DNS on/off for its own authenticated Tapik multiplexed
session. For Bridge Control Panel edit the user and enable **Permit client Smart
DNS on/off**; or:

    python -m tapik_bridge.admin --config bridge_server.json set <user> --smart-dns-choice on
    python -m tapik_bridge.admin --config bridge_server.json set <user> --smart-dns-choice off

Here admin "off" revokes choice, not the Bridge's inherited default. Existing
sessions disconnect when the permission changes. New client profiles can
select Bridge default (inherit), Smart DNS on, or Smart DNS off; only the
Tapik transport with TLS is supported for explicit requests. CLI:

    python -m tapik_bridge.client --server <bridge> --user <user> --smart-dns on

The Bridge advertises negotiation v1 after authentication; explicit requests
must be acknowledged with the matching choice and permission. Additive v1 ACK
fields `default_mode` (on/off) and `effective_mode` report the configured default
and this session's actual selection; clients relying on previous v1 fields are
unchanged. Old server,
denied account, or missing provider for explicit on fail closed rather
than silently falling back to legacy per-stream transport. Selecting off is
an administrator-authorized opt-out, using ordinary direct resolution; on
still obeys the Bridge domain allowlist. No client-supplied DNS address or
scope is accepted, no other session gets changed, and existing upstream/BLOCK
precedence and private-address restrictions are unchanged. Named direct UDP
remains denied under inherited-on or explicit-on Smart DNS; inherited-off or explicitly permitted off follows
normal Bridge UDP policy. IP-literal-only traffic and standard non-Tapik
protocols still have no client-selectable Smart DNS semantics. Full-system
Windows TUN end-to-end and actual provider/TLS route validation are not yet
field-tested. The profile setting is not an OS-wide DNS change.
