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

## Config Test: verify one authorized endpoint, without starting a tunnel

Config Test is separate from Site Check and the general doctor. It is an explicit
**preview** unless `--config-probe` is supplied. Use only an endpoint or profile
that you are authorized to test. The check does not scan, ingest a public feed,
try other addresses, authenticate, send credentials, serve traffic, change VPN,
firewall, DNS or routing configuration, or access application services.

```sh
# Preview one existing Windows profile; 1-based index
python -m tapik_bridge.diagnose --config-test profiles.json --config-profile 1
# Explicit consent to test that selected endpoint
python -m tapik_bridge.diagnose --config-test profiles.json --config-profile 1 --config-probe

# Preview a single Linux profile
python -m tapik_bridge.diagnose --config-test /etc/tapikvpn/profile.json

# Preview an explicit endpoint, including optional verified TLS
python -m tapik_bridge.diagnose --config-host example.com --config-port 443 --config-tls
# Authorized endpoint check (runs only when --config-probe is present):
python -m tapik_bridge.diagnose --config-host example.com --config-port 443 --config-tls --config-probe --config-attempts 2 --config-timeout 15
```

A selected Windows profile is limited to the native Tapik Bridge, SOCKS5 or HTTP
Proxy profile fields; the Linux profile uses its native single-profile schema.
A profile's raw credential fields may exist in the selected file, but they are
not used, returned or retained in an endpoint object or report. Credential URLs,
external configuration links, embedded WG configurations, unknown fields and
unsupported representations are rejected. The profile JSON is bounded to 128 KiB
and 100 profiles. No profile names, file paths, hostnames, ports, DNS IPs,
credential values or arbitrary exception strings are emitted. Profile index is
the only profile identifier in the report. Command-line arguments can still
appear in the invoking shell's history.

One public hostname (system DNS once, one pinned public address) or public IP
literal is permitted. Mixed public/private DNS answers fail closed. Private LAN
devices and arbitrary URI/credential inputs are not supported in this mode.
The total time budget is 1–20 seconds and the attempt count 1–3. TCP connect
attempts are measured separately from optional hostname/certificate-verified TLS.
The TLS check uses public system trust (not Tapik TOFU or self-signed bridge
pinning); certificate failure therefore does not establish that the native
authenticated tunnel cannot connect. No unverified TLS retry is performed.
SOCKS5 and HTTP Proxy profile tests are TCP-only; explicit endpoints can select
verified TLS. Non-TCP profiles, such as WireGuard, are not tested by this check.

The output reports completed TCP connect attempts, failures as a percentage of
completed attempts (not network packet loss), successful connection latency
min/max/mean, per-attempt TLS evidence and explicit not-run/cancelled states.
It never claims a successful authenticated tunnel, application quality, ISP
filtering, or packet loss; those are not measured. The probe uses the existing
OS network path unchanged and cannot verify tunnel routing or Kill Switch behavior.
A successful TCP (and requested TLS) attempt can exit 0; lack of such an
observation exits 1, invalid input exits 2, and cancellation exits 130.
A preview exits 0 and attempts stay not-run. No history file is written by this
mode and no external report submission exists.

Current coverage is source CLI and deterministic local fixtures only, not a
packaged GUI, real authorized endpoint, authenticated bridge, or production
network acceptance.

```sh
python -m unittest discover -s tests -p test_configtest.py -v
```

## Windows client dialog

Open **Settings → Site / Config diagnostics (preview, probe, history)**. The
existing network doctor and automatic connection selection are unchanged.

1. Select Site (one public HTTP/S origin), the currently selected saved profile,
   or an explicit public endpoint and TCP port. Verified TLS is selectable for
   explicit endpoints.
2. Press **Preview (offline)**. No network activity occurs. Changing the form
   invalidates preview, and the selected saved profile is revalidated before
   starting a probe.
3. Press **Confirm and probe** and confirm your authorization. The window uses
   the same bounded engines as the source CLI (15-second total budget, at most
   two endpoint TCP attempts). Probes require a disconnected, idle client;
   connection startup and other diagnostics cannot begin while its probe is active.
4. Review the individual stage status, evidence and observed durations. HTTP
   errors and redirects are observations; certificate errors are distinct from
   TCP failures. Cause is not determined; authenticated VPN, packet loss, and
   application quality are not measured. Cancel marks an interrupted check as
   cancelled, rather than an outage; a current bounded OS operation may finish
   before cancellation is returned. Closing requests cancellation and releases
   the app's diagnostic lock when the operation drains.

For Site Check only, choose a local history JSON file, then explicitly save the
current redacted result or import one strictly validated standalone report.
List entry IDs and compare two existing IDs offline. Import provenance remains
unverified and target/path identity unknown. No automatic history write, external
submission, profile name, credential, endpoint, or raw exception is logged.
The detailed report stays within the window unless you explicitly save it.

The window is English with a Persian evidence caution. The controller and
Windows wiring are covered by local mock-based tests. A real Tk widget smoke
test uses injected fixture reports and runs only when a graphical display is
available. Real Windows installation, graphical rendering and actual endpoint
or authenticated tunnel acceptance are distinct from these fixture tests.

## Offline summary and observation trend

When a local Site Check history file is selected, Windows **Offline summary**
displays counts of HTTP responses, redirects, HTTP error responses, inconclusive
and cancelled checks, plus stage outcomes and successful stage durations
(minimum/median/maximum). **Observation trend** displays the ordered history
entries, fixed stage outcomes and durations. The existing comparison still
allows two explicitly selected entries. No probe is triggered by these actions.

The portable JSON equivalent (reads only the selected history file):

```sh
python -m tapik_bridge.diagnose --site-history checks.json --site-summary
```

The summary preserves the 100-entry/256 KiB history limits and is itself bounded
to 256 KiB. It separates local observations from imported-unverified evidence
and HTTP from HTTPS; it does not combine them into an availability percentage.
Every cancelled report remains cancelled; its earlier passed stage durations
remain observations but are excluded from the latency statistics/series. Failed,
not-run and not-applicable stages have no eligible latency sample. A zero
observed duration is valid data, not missing. Statistics use passed stages of
non-cancelled reports (including a stage passed before a later inconclusive
failure), not overall successful browsing. First/last differences are differences
between observations, not same-site trends: hostname and path identity were
deliberately never recorded. Observations are ordered by history ID and timestamps
record when the record was saved/imported, not necessarily when imported
measurements were performed. The output contains only bounded validated metadata
and fixed evidence/result labels, never target/addresses, response content,
credentials or history path. No claim is made about filtering cause, throughput,
packet loss, availability or the authenticated VPN.

Config Test remains ephemeral and does not write history. The summary operates
on existing Site Check history v1 only and changes no history format, file or
record. A future independent Config history would require explicit user consent
and strict validation before storage. Any proposed periodic check would require
a separate explicitly enabled target, bounded interval/volume, foreground
visibility, clear cancellation/disable controls, and a policy to mark cancelled
outcomes separately; this work does not enable background checking or scanning.
