# Patterniha community subscription review (offline candidate intake)

This optional separately implemented adapter recognizes the *local export format* of the
[Patterniha Free-Configs repository](https://github.com/patterniha/Free-Configs),
documented in its README at [5ef75c3](https://github.com/patterniha/Free-Configs/tree/5ef75c327c8816bfaa0779517d78eea715251d33).
The repository's license is MIT. Its community-sourced list is not proof that individual
proxy accounts/endpoints are authorized, safe, current or available. Provider permission
and terms must be verified independently; the operator records that approval locally.
No feed contents, third-party account credentials, embedded nodes, client code,
obfuscation or SNI techniques were copied into TapikVPN.

## Local workflow

Only an operator-selected local text export (one link per line, optionally canonical
base64) is read using the existing bounded safe file reader. Blank/comment lines are
ignored. The existing strict subscription parser accepts only supported ordinary
TCP verified-TLS VLESS/VMess/Trojan and standard AEAD Shadowsocks. Unsupported
protocols, nonstandard/security-disabled transports, plugins, malformed links,
untrusted/private literal addresses and duplicate normalized records are excluded.
The safe row status explains syntax validity only; generic strict-validation failure
is labeled malformed/disallowed and no raw diagnostic is printed.

1. Obtain an authorized local export through your own process; keep it private.
2. Explicitly review the export. The terms reference is a nonsecret local record of
   actual provider authorization, and expiry is a UTC epoch up to 31 days in the future.

```sh
python -m tapik_bridge.patterniha_intake preview \
  --file /private/authorized-export.txt \
  --terms-ref operator-permission-001 --valid-until <UTC-epoch> --authorized
```

The optional `--export-commit` binds an operator-attested 40-character source commit;
it is **not** a verification that the local contents match that revision. No feed URL
or live provider is contacted. Unsupported/malformed/duplicate entries do not block
review of eligible rows. All eligible rows remain health unknown, and review displays
only ordinal IDs, protocol types, status, duplicate source ordinal and redacted
confirmation hashes. No remote URL, tag, password, UUID, subscription link or endpoint
is printed.

3. After reviewing, choose explicitly **one validated unique candidate** using the same
   file/provenance arguments with action `selection-preview`, `--feed-confirm
   <review_sha256>`, and `--candidate item-NNN`. This previews the private single-candidate
   handoff and revalidates it using the standard existing intake parser.
4. Use action `select` with the identical arguments plus `--confirm
   <selection_sha256>` and `--out-dir /private/existing-0700-directory`. The existing
   secure writer creates one new owner-only 0600 JSON file with one outbound,
   never overwrites or follows a final symlink, and emits no credentials. Do not
   share/commit this private file. Exact raw feed bytes, chosen format, provenance
   including expiry and chosen candidate are bound by both review hashes.
   A changed feed or expired permission requires new review.

5. Continue through the existing [private subscription intake and isolated sidecar
   workflow](subscription-intake.md) with **that one-item JSON file**,
   `--format sing-box --source-id patterniha-free-configs
   --basis provider-published-authorized`, and the same authorization reference
   and expiry. Re-preview its exact bytes and verify the single review hash.
   Manual operator verification, explicit isolated sidecar staging, validated
   registry and per-account grants remain separate. This adapter does not itself
   rank unknown endpoints, enable connections, write Bridge policy, scan, start
   software or initiate network requests.

This slice intentionally does not implement live refresh or automatically import
credentials. Secure file staging remains POSIX-only with existing writer guarantees.
It does not claim source/current provider ownership, peer health, connectivity,
native OS field acceptance or a complete VPN mode.

Run `python -m unittest tests.test_patterniha_intake`: synthetic mixed rows, canonical
base64, malformed/unsupported/duplicate diagnostics, expiry and authorization,
credential redaction, no network or process execution, exact selection, owner-only file,
no overwrite and actual CLI review-to-existing-intake handoff.
