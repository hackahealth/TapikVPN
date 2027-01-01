# Emergency Connect: offline TapikPool metadata (phase 1)

This module is an isolated, offline foundation for issue #30; it is **not**
a working emergency connection mode. The current Windows/Linux/Android clients
and Bridge keep their existing behavior. No public catalog, credentials, URLs,
endpoint discovery, network probes or tunnel routes are added.

`tapik_bridge.emergency_pool.verify_catalog` accepts bounded UTF-8 JSON bytes
containing base64 `payload` and `signature`. An application must independently
enroll an Ed25519 public key and pass it to the verifier. The signature covers
the exact decoded payload, preceded by the ASCII domain
`TAPIKVPN:pool-metadata:v1` and one null byte. The payload is a strict object:

- `version`: integer 1; `sequence`: positive monotonically increasing integer.
- `issued_at`, `expires_at`: UTC Unix seconds; validity at most 24 hours.
- `entries`: at most 256 objects, each an opaque identifier, trust class
  (owned/managed/public), and expiry within the catalog validity period.
- `revoked`: up to 256 opaque identifiers prohibited even if in entries.

Unknown fields, duplicate fields/IDs, bad signatures, expired or future catalogs,
rollback and same-sequence conflicts fail closed. A same-sequence reload must
match the stored SHA-256 payload digest. The embedding client must preserve the
highest accepted sequence and digest atomically across restarts, independently
of catalog retrieval. It must also maintain local revocations and independently
trusted time. Revocation freshness is bounded by validity; a cached catalog
cannot detect new remote revocations until refreshed.

`eligible_ids` is a pure authorization filter, not a route selector. It returns
only unexpired IDs explicitly selected by the user and whose locally assigned
trust agrees with the signed metadata. The feature is disabled unless explicitly
enabled; public IDs need an additional opt-in; both catalog and local revocation
lists are honored. The caller must supply only verified catalogs and validate
against the current pinned key/rollback state again immediately before use.

A publisher's signature does not establish provider trustworthiness. No return
value implies reachability, encryption, anonymity or permission to send traffic.
An empty result or any verification error means stop; never fall back silently to
direct or unknown public connectivity.

## Local tests
`python -m unittest discover -s tests -p test_emergency_pool.py`

Tests use only synthetic metadata and ephemeral Ed25519 keys; they perform no
network operations. Production integration remains deliberately open: trusted
enrollment, key rotation, persistent replay and revocation state, explicit UI
consent, isolated reachability tests, safe routing/kill-switch integration,
and platform-specific validation. No release or CI invocation is required for
this metadata-only step.
