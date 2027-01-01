# Standalone target-bound HTTPS connector (P0)

This is an explicit isolated library adapter, **not an active VPN, browser
proxy or general SOCKS/CONNECT listener**. It is not invoked by client startup,
updates or automatic fallback. There is no LAN or local listener, no OS DNS
change, no TUN, route or firewall manipulation. The direct source IP is visible
to the resolver and destination. It does not use a Bridge subscription as
authorization for the direct source IP.

Instantiate DirectHTTPSConnector with the separately approved DirectSmartDNS
policy, a live authoritative DirectAccessState function and a transition lock.
Call fetch with a configured, named HTTPS origin, a same-origin path and GET
or HEAD. The adapter rejects IP literals, other domains, arbitrary ports,
arbitrary headers/requests, absolute or network-path URLs, CONNECT and
non-GET/HEAD methods. It accepts only public numeric provider results,
checks every returned address again, dials with AI_NUMERICHOST and uses the
original canonical domain as TLS server_hostname and HTTP Host. System CA
verification and hostname validation are mandatory; there is no insecure
certificate bypass. Redirects are returned as-is and never followed. A
bounded raw HTTP/1.x response and status are returned, not a general-purpose
HTTP parser, download-integrity guarantee or application response validator.
Response data is capped at 256 KiB and overflow is marked truncated. Other
limits include a 25-second request deadline, four vetted address attempts
before sending HTTP, and a 3-second transition-lock acquisition timeout. No
default resolver, alternate destination, VPN/proxy fallback or replay after
sending a request is permitted.

## Safety / future integration gate

The adapter rechecks runtime state before DNS, after DNS, before each dial,
after TLS handshake and during HTTP I/O. Unknown, active, connecting,
disconnecting, Kill Switch or leak protection state blocks the operation.
Provider authorization and direct-egress consent still apply. A protection
change or denial aborts the connection rather than sending application data.
The transition lock must be shared by all authoritative client transitions;
passing a local dummy lock or invented state is not proof that the OS is
safe. A future integrated client must coordinate cancellation/priority of
emergency protection changes with this short-lived request, and must refuse
to activate whenever it cannot establish the actual OS egress/protection
state (including background VPNs). No such integration is shipped here.
No service is registered and no existing client routes change.

## Local verification

`python -m unittest discover -s tests -p test_direct_https.py`

Fixtures generate an ephemeral TLS certificate for example.org and replace the
numeric dial with a real loopback TLS connection. They verify exact numeric IP
and port, original TLS SNI/hostname, certificate mismatch rejection, Host and
path preservation, bounded raw response, redirect refusal, no HTTP data if
state changes at handshake, no DNS/dial while state is unsafe or transition
lock busy, no system fallback, invalid/private target rejection, and mandatory
certificate verification. No real provider, account, public destination,
or operational host was accessed. Full client integration, OS-state
coordination, provider authorization/reachability and production acceptance
remain separate.
