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

## Opt-in local history and comparison

History is disabled unless the caller supplies a local JSON filename. No periodic
checks, network upload, browser/HTML renderer, or server history is enabled.

```sh
# Save one explicitly requested check to a local history
python -m tapik_bridge.diagnose --site-check example.com --site-history checks.json
# Show stored entries without network activity
python -m tapik_bridge.diagnose --site-history checks.json
# Import one standalone JSON report without performing a check
python -m tapik_bridge.diagnose --site-history checks.json --site-import report.json
# Compare two entries by ID, also offline
python -m tapik_bridge.diagnose --site-history checks.json --site-compare 1 2
```

Only the exact redacted v1 report schema is accepted, with fixed field names and
evidence labels, finite bounded observations, and consistent stages. Extra fields,
duplicate JSON keys, invalid status combinations, unexpected strings (including
URLs, addresses, HTML/script, secrets), malformed or oversized JSON are rejected;
unknown data is not copied into history. Each entry includes an increasing ID, UTC
recording/import time, validated report and local/imported-unverified provenance.
A standalone imported report is a claim, not verified evidence. History files
are capped at 100 entries / 256 KiB; input report files at 16 KiB. No truncation or
automatic deletion; choose another file when full. Files must have a .json suffix;
only regular non-symlink files are read. An invalid existing file is never replaced.
A temporary private file is flushed and atomically replaced, with an exclusive
local lock to serialize cooperating writers. If a process crashes and leaves the
lock, verify no writer is active before removing that lock yourself.

Comparisons display actual status and latency observations and compute latency
deltas only when both stages passed in the same scheme and neither check was
cancelled. Inconclusive, failed, not-applicable and not-run stages stay distinct.
As target names and network identity are deliberately absent, comparison never
asserts that two reports tested the same site or path. They cannot prove a change
in ISP filtering, throughput, packet loss or availability. A cancellation is saved
as cancelled when history was requested, not as an outage; exit code remains 130.
History errors are explicit exit 2, without exposing untrusted file content.

All history operations are local. CLI history fixtures can be run together with
the original Site Check fixtures:

```sh
python -m unittest discover -s tests -p 'test_site*.py' -v
```

GUI graphs, periodic scheduling with consent/cancellation, general doctor
latency/loss/speed history, profile testing and packaged-platform validation remain
separate work. The history records only Site Check observations, not raw URLs,
hostnames, IP addresses, page text or bridge credentials.
