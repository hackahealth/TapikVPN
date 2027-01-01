# Plan F — offline signed catalog file ingress

Distribution is metadata-only. A user/operator may save a signed catalog
attachment received through a permitted Telegram channel or any other
authorized distribution method. TapikVPN does not connect to Telegram,
post messages, retrieve tokens, use MTProto, proxy arbitrary traffic or
automatically connect to anything. No supplied link, script, config, or
instruction is executed. Only the existing signed TapikPool metadata
schema (opaque ID, trust class, expiry/revocations) is acceptable.
Issuer must never encode personal details or credentials into IDs; this
file format disallows extra fields and this CLI does not display IDs.

Use the existing POSIX-only private replay-state cache and a raw
32-byte Ed25519 **public key file independently obtained from the operator**.
Never derive trust from the received catalog or an attached key; obtain
its SHA-256 fingerprint through a separate verified source. Enrollment
is explicit, creates only a new dedicated directory, and never resets
existing or corrupt state. Do not use a private key file.

Examples (placeholders, no external service involved):

```sh
python -m tapik_bridge.control_catalog_ingress --cache /private/new-cache --key /private/trusted-pool.pub enroll --confirm-pin <trusted-key-sha256>
python -m tapik_bridge.control_catalog_ingress --cache /private/new-cache --key /private/trusted-pool.pub preview --file /private/selected-catalog.json
python -m tapik_bridge.control_catalog_ingress --cache /private/new-cache --key /private/trusted-pool.pub import --file /private/selected-catalog.json --confirm-sha256 <envelope-sha256-from-preview>
python -m tapik_bridge.control_catalog_ingress --cache /private/new-cache --key /private/trusted-pool.pub status
```

Preview reuses the current cache pin, highest sequence, digest and trusted
clock checks without replacing state. Output contains only counts,
times, digests, sequence and pin. Revoked/expired entries are excluded
from the displayed non-revoked/unexpired counts. Even a valid entry is
not a route authorization, connection, or proof of provider safety.

Import recomputes SHA-256 for the exact selected file bytes and requires
explicit confirmation of the preview hash. Any changed file (even JSON
whitespace) needs a new preview. Existing Ed25519 verification authenticates
the signed payload bytes and rejects extra/duplicate fields, rollback,
sequence conflicts, wrong pins/signatures and expired/future catalogs.
Accept rechecks the live state under the existing lock before atomically
persisting. No reset or fallback occurs after invalid input. Local
authorization and locally maintained revocation policy remain entirely
separate; importing metadata does not clear or modify them.

Input is bounded to regular files and rejects final symlinks/FIFOs.
The cache owner and file permissions remain checked by the existing
secure POSIX implementation. Windows import is intentionally unsupported
until equivalent ACL, locking, and atomic persistence are tested.
System time must be independently trustworthy; no network time or
revocation fetch is performed. As with the existing cache, administrator
or snapshot rollback is outside local-file protection. This is a local
operator workflow only; no runtime routing or channel automation was added.
