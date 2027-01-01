# Site Check (FilterNet v3.1 follow-up, #29)

Run explicitly from a source Python installation:

```sh
python -m tapik_bridge.diagnose --site-check example.com --site-timeout 15 --json
```

This command is independent of the existing general doctor and reports only DNS, TCP, TLS and HTTP observations for **one** chosen public HTTP(S) origin. It does not change DNS, transport, routing, kill-switch, access policy or server settings, and does not automatically send the result anywhere. It uses the system's current DNS and network path; it does not select a physical interface or a proxy. It is not a test of bridge authentication or full browsing.

- HTTPS is the default; HTTP must be requested explicitly. Only a domain or origin with an optional trailing slash is accepted. No credentials, URL paths, queries, fragments, literal IPs, custom ports or redirects.
- DNS uses the system resolver via a bounded child process (maximum five seconds); non-public, multicast, transition-form or excessive DNS answers fail closed. Only the first eligible result is tried, pinned to the connection: IPv4/IPv6 results or other CDN endpoints are not compared.
- TCP connection and (for HTTPS) certificate/hostname-verified TLS use the same socket. TLS verification cannot be disabled. A single root `HEAD /` request reads only the bounded HTTP status line, not headers or body.
- The total timeout is 1–20 seconds (15 seconds by default), with per-operation timeouts and cancellation checks between stages and during status reads. A cancelled check exits 130 and is marked cancelled rather than a network failure. Cancellation cannot necessarily interrupt a synchronous OS call immediately; its remaining timeout applies.
- JSON contains only fixed stage evidence labels, stage durations, address count/family, protocol and numeric HTTP status. Hostname, resolved IP, headers, content, exception text and credentials are never emitted. The target is still visible to normal DNS/network infrastructure and may appear in the invoking shell's command history. The output is printed locally only; sharing/saving it is the caller's choice. HTML, support bundle, no-redact, proxy and interface options cannot be combined with this mode.
- `passed` means the stated stage observation was made; `failed` identifies a stage where it was not. `not_run` and `not_applicable` are explicitly distinct; `cancelled` never means outage. Every report has `cause: not_determined`: a failed DNS lookup, refusal, TLS reset, certificate error, or 403/451/5xx response alone cannot establish filtering, reachability of other addresses, or an ISP's intent.
- A final HTTP response (including redirects and HTTP error statuses) is transport evidence and exits 0; no final response exits 1. It does not imply a successful page load. Redirects are never followed; an interim-only response is inconclusive.

The source CLI and synthetic fixtures are implemented. Frozen executable support is not asserted: a bounded resolver is deliberately unavailable rather than recursively invoking a bundled executable. Android/Chrome/Windows UI, profile Config Test, history/graphs/import and cross-platform acceptance are separate #29 stages. This work is an original implementation informed by FilterNet v3.1.0 (MIT, Aiden Azad), not a copy of upstream source; existing attribution is unchanged.

Local regression command (from a checkout): `python -m unittest discover -s tests -p test_sitecheck.py -v`.
The fixtures inject DNS answers and sockets and mock process handling; no response came from a live service. No production deployment or CI run is needed for these fixtures.
