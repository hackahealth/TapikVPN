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

## Phase 2: POSIX replay-state cache

`tapik_bridge.emergency_cache.CatalogCache` adds durable metadata state to
the offline verifier. Enrollment is an explicit operation requiring a
**new dedicated directory** under a user-owned, trusted location and an
independently enrolled Ed25519 key. Opening an existing cache never enrolls,
resets or repairs it. State and lock are regular, single-link files owned by
the effective user, mode 0600; directory mode 0700. Symbolic links at the
directory/file boundary are rejected. All state operations use the opened
directory descriptor and hold an exclusive advisory file lock. State updates
write a new private file, fsync it, atomically replace the old file and fsync
the directory before returning. The lock file persists across restarts.

The state binds the key fingerprint, highest accepted sequence, exact payload
digest, accepted time, and signed envelope. Even an expired stored envelope
must authenticate at its accepted time before a replacement is considered.
An invalid download, conflicting sequence, wrong key, malformed state,
missing state or backward supplied time fails closed. An expired catalog may
be replaced only by an otherwise valid non-rollback catalog; it cannot be
used to authorize IDs. Key rotation/recovery must be handled as a distinct
trusted administrative operation and is deliberately not implemented.

This cache protects against accidental corruption, normal concurrent processes
and access by unrelated nonprivileged users on a suitable POSIX filesystem.
It is not an anti-rollback trust anchor against a malicious local account,
administrator, snapshot rollback or loss of the whole directory; independently
trusted enrollment and durable external state are necessary for those cases.
The caller supplies trusted time. No network filesystem guarantees are claimed.
The client must still require explicit per-ID local authorization; the cache
stores no credentials or locally granted permissions and never connects.

Windows intentionally rejects this implementation until an equivalent
Windows ACL, file-lock/atomic-replacement implementation is built and tested.
Neither the Windows UI nor automatic route selection has been changed.

`python -m unittest discover -s tests -p 'test_emergency*.py'` exercises
synthetic signatures and real isolated temporary POSIX cache directories,
including competing writer threads and processes, expiry, failed writes,
invalid state, incorrect key and permissions.
