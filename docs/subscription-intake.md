# Authorized V2Ray / sing-box subscription intake (offline preview)

This increment deliberately separates **syntax/import review** from a live connection.
A subscription is credential material, not a list of trusted public servers.

## Supported local formats

- Plain UTF-8 list of one share link per line (maximum 128 records / 256 KiB).
- Canonical base64 encoding of that list.
- A narrowly extracted sing-box JSON object with only `outbounds` and supported outbound fields.
- Standard TCP VLESS, VMess (AEAD / alter_id=0) and Trojan with normal verified TLS; AEAD Shadowsocks (no plugin).
- No full application configuration, arbitrary routing rules, DNS/remote includes, disabled certificate verification, UDP/TUN, arbitrary plugins, legacy ciphers, private or special literal endpoints, or automatic setup.
- Full V2Ray/sing-box configurations, QR images and other transport extensions are not supported by this intake. Do not rewrite unknown fields to make them pass.

Operator supplies the source ID, a nonsecret internal reference to relevant authorization/terms, authorization basis and expiry (UTC epoch, at most 31 days). "Free" is not a trust class or a proof that redistribution or service use is authorized. Unknown aggregator lists and credentials not intended for this operator are not eligible. Health remains unknown. No endpoint, address, user ID, password, original tag or URI is printed.

## Operator workflow

Use the original private export stored in a controlled location, not a repository or a public issue. The POSIX CLI uses a bounded regular file read, rejects symlinks and never fetches a URL. Windows secure file input is not implemented in this slice; the parser can be used by a later authorized UI with a vetted file picker.

```sh
python -m tapik_bridge.subscription_intake preview --file /private/authorized-export.txt \
  --source-id office-vpn --basis provider-account --terms-ref authorization-001 \
  --valid-until <future-UTC-epoch> --authorized
```

After reviewing the redacted result, use the same arguments with `approve` and the exact locally returned `--confirm <confirmation_sha256>`. The confirmation covers the raw bytes, selected format and provenance including expiry. Approval re-parses and re-checks validity, and produces metadata only. Keep the confirmation hash local because the source may contain private material. The CLI writes no secrets or persistent configs, makes no network calls, doesn't validate account credentials or contact a provider, and never starts/installs software or registers a route. Existing Bridge account grants remain unchanged. No raw provider links or exported credentials can enter the ordinary authenticated per-user route catalog via this module.

A future runtime integration must accept only explicit operator-approved isolated loopback TCP egress adapters via the existing registry; complete authenticated per-user route authorization, network/DNS pinning, TLS and fail-closed health proofs independently first. Merely approving this metadata is not a runtime or session grant.

## Public/vetted source policy

Official documentation, not proxy aggregation sites, establishes syntax and operator responsibilities:

- [sing-box outbound API](https://sing-box.sagernet.org/en/docs/configuration/outbound/) and [VMess](https://sing-box.sagernet.org/en/docs/configuration/outbound/vmess/) / [Trojan](https://sing-box.sagernet.org/en/docs/configuration/outbound/trojan/) / [Shadowsocks](https://sing-box.sagernet.org/en/docs/configuration/outbound/shadowsocks/) documentation describe client configuration types, not an entitlement to any public server.
- [V2Fly configuration overview](https://www.v2fly.org/en_US/config/overview.html) documents independently configured nodes; [V2Fly VMess guide](https://guide.v2fly.org/en_US/basics/vmess) describes its UUID account format. Software licensing does not license third-party account credentials or endpoints.
- [Tor Project](https://www.torproject.org/) describes its volunteer-based network and free tools. That network is not a feed of V2Ray/VMess credentials; use the existing separately authorized Tor adapter and review provider-specific scope. Do not scrape or turn unrelated public connections into subscription items.

No free credential feed was verified for this user's authorized use; none is embedded or downloaded. For a provider-published list, retain its explicit permission and terms record separately, confirm redistribution/use scope, validity and revocation, and accept only an operator-selected authorized export. TapikPool's existing signed metadata import remains separate and cannot be bypassed by unsigned subscription files. Never copy provider account credentials to GitHub issues, logs or public manifests.

## Acceptance

`python -m unittest tests.test_subscription_intake` covers local format parsing, strict security schema, expired/unapproved inputs, exact review binding, redaction, malformed and duplicate data, no automatic network/process operations, and the CLI preview/approve/symlink rejection flow. Live connection/provider checks, GUI, source retrieval, credentials vault and isolated sidecar setup remain separate.
