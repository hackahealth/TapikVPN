# TapikVPN local read-only Bridge status dashboard (development)

A minimal web UI for an operator already authorized to read the Bridge configuration
on the same computer. This is an independent implementation inspired by the
MIT-licensed web-panel concept in [Behno-VPN, commit 1e6256a0](https://github.com/Behnam-Bashiri/Behno-VPN/commit/1e6256a0c0a3c13b006afdd3fd7ad998aed73bbb).
No Behno authentication, configuration-editing, Telegram/mobile-provisioning code,
resources or APK were imported. Existing TapikVPN MIT notice remains intact.

## Explicit local launch

From the authorized Bridge installation folder, using its own Python environment:

```text
python -m tapik_bridge.local_status_dashboard --config bridge_server.json
```

The command validates the selected configuration and prints a random localhost URL,
username `local` and a fresh temporary password. Open that URL on **the same host**,
enter the printed local dashboard credentials in the browser's authentication
prompt and refresh manually. Ctrl+C stops the listener. The optional `--port`
chooses a local high port; default is a randomly assigned free port.
If the configured data directory is external, pass its explicit local path with
`--data-dir`. Do not share the temporary password, redirect it into shared logs,
or publish the URL through a reverse proxy/tunnel. No remote bind option exists.

The HTTP connection is IPv4 loopback only; this is not a TLS-enabled remote admin
service. Trust is the authorized, non-hostile local operating system. The browser
uses the temporary local capability, not a Bridge user's password. Strict literal
Host validation, exact authorization, same-origin restrictions, no-store and
anti-frame/CSP headers are included. The UI has no write/command endpoints and
does not install/persist a server, user or background service. This is not
intended to resist untrusted local administrators or operate on a shared
untrusted host.

## What it displays

- Total accounts; per-account ordinal in original configuration order (no raw
  username, password, phone/email, identity, device names, IPs or keys).
- Configured quota, remaining days, default path/Smart DNS permission and
  validated named-route IDs, administrator-defined service group IDs and
  allowed route IDs. Labels/domains/provider endpoint values are not shown.
- Session, device and stream counts from the server's local `live.json` only
  when fresh (up to 30 seconds), configuration read precedes the sample and
  user sets match. Counts are descriptive telemetry, not a session grant.
- Current-sample usage/remaining quota when available; otherwise historical
  persisted `usage.json` usage explicitly labeled historical, no invented
  remaining quota. Numeric zero, missing, unlimited and no expiry are distinct.
- A redacted JSON view of the same projection. Raw config/live/usage cannot
  be requested from the web UI. No provider health/net connectivity claim.

Invalid config or route policy fails closed. Missing/stale state produces
unknown counters rather than false zero/healthy claims. File reads are bounded,
regular-file-only and reject final symlinks and duplicate JSON keys. No
provider or other host is contacted, and configuration/state bytes are not
modified. The same current Tapik named-egress/service policy validation is
used; this is never authorization to activate a route.

Run local synthetic regression:

```text
python -m unittest tests.test_local_status_dashboard
```

The tests include actual loopback HTTP requests, local authentication, cross-site
and Host refusal, stale-data handling, credential redaction, no mutation,
unsupported path/method rejection and CLI preflight/exit. This is intentionally
not a browser/device field test or an Internet-accessible administration panel.
