"""Offline signed TapikPool metadata file ingress; no network dependencies.

An operator selects a local file delivered by a permitted channel (including a
Telegram attachment). This module never talks to that channel, follows a link,
downloads content, interprets configuration/commands, or opens a route.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .emergency_cache import CatalogCache, fingerprint
from .emergency_pool import CatalogError, MAX_ENVELOPE, TRUST_CLASSES


def _read_file(path, limit):
    # POSIX-only, matching the cache's actual security boundary. No FIFO reads
    # or symlink-follow; filesystem locations must be explicitly selected.
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        raise CatalogError("secure metadata import unavailable on this platform")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
                raise CatalogError("invalid file type or size")
            raw = f.read(limit + 1)
        if not raw or len(raw) > limit:
            raise CatalogError("invalid file size")
        return raw
    except OSError as exc:
        raise CatalogError("cannot read selected local file") from exc


def read_key(path):
    raw = _read_file(path, 32)
    if len(raw) != 32:
        raise CatalogError("expected raw 32-byte trusted Ed25519 public key")
    try:
        return Ed25519PublicKey.from_public_bytes(raw)
    except ValueError as exc:
        raise CatalogError("invalid public key") from exc


def enroll(cache_path, key, *, now, confirm_pin):
    # Initial enrollment is separate from import; pin independently confirmed.
    if type(confirm_pin) is not str or confirm_pin != fingerprint(key):
        raise CatalogError("independently trusted key fingerprint confirmation required")
    cache = CatalogCache.enroll(cache_path, key, now=now)
    return {"status": "enrolled_empty", "key_pin": cache.pin, "connects": False}


def _summary(catalog, cache, now, status, envelope_sha256=None):
    current = [entry for entry in catalog.entries
               if entry.id not in catalog.revoked and now < entry.expires_at]
    result = {
        "status": status,
        "sequence": catalog.sequence,
        "issued_at": catalog.issued_at,
        "expires_at": catalog.expires_at,
        "key_pin": cache.pin,
        "payload_sha256": catalog.digest,
        "entry_count": len(catalog.entries),
        "revoked_count": len(catalog.revoked),
        "excluded_entry_count": len(catalog.entries) - len(current),
        "unexpired_nonrevoked_count_by_class": {
            trust: sum(e.trust == trust for e in current) for trust in sorted(TRUST_CLASSES)
        },
        "local_authorization_granted": False,
        "connects": False,
    }
    if envelope_sha256 is not None:
        result["envelope_sha256"] = envelope_sha256
    return result


def preview(cache, envelope_file, *, now):
    raw = _read_file(envelope_file, MAX_ENVELOPE)
    catalog = cache.preview(raw, now=now)
    return _summary(catalog, cache, now, "verified_preview_only",
                    hashlib.sha256(raw).hexdigest())


def import_catalog(cache, envelope_file, *, now, confirm_sha256):
    raw = _read_file(envelope_file, MAX_ENVELOPE)
    digest = hashlib.sha256(raw).hexdigest()
    if type(confirm_sha256) is not str or confirm_sha256 != digest:
        raise CatalogError("exact envelope preview confirmation required")
    # Reuse the same lock, signature, key pin, clock and replay checks as the
    # existing cache. The exact bytes compared to consent are the bytes stored.
    catalog = cache.accept(raw, now=now)
    return _summary(catalog, cache, now, "metadata_cached_only", digest)


def status(cache, *, now):
    return _summary(cache.load(now=now), cache, now, "revalidated_metadata_only")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline metadata-only catalog file control plane")
    parser.add_argument("--cache", required=True, help="dedicated user-owned POSIX cache directory")
    parser.add_argument("--key", required=True, help="independently trusted raw Ed25519 public key file")
    sub = parser.add_subparsers(dest="action", required=True)
    p = sub.add_parser("enroll", help="create a new cache, never reset an existing one")
    p.add_argument("--confirm-pin", required=True, help="independently verified public key SHA-256")
    p = sub.add_parser("preview", help="verify selected file without updating cache")
    p.add_argument("--file", required=True)
    p = sub.add_parser("import", help="cache exactly the previously previewed envelope")
    p.add_argument("--file", required=True)
    p.add_argument("--confirm-sha256", required=True, help="exact envelope SHA-256 from preview")
    sub.add_parser("status", help="revalidate cached metadata without opening any connection")
    args = parser.parse_args(argv)
    try:
        now = int(time.time())
        key = read_key(args.key)
        if args.action == "enroll":
            result = enroll(args.cache, key, now=now, confirm_pin=args.confirm_pin)
        else:
            cache = CatalogCache(args.cache, key)
            if args.action == "preview":
                result = preview(cache, args.file, now=now)
            elif args.action == "import":
                result = import_catalog(cache, args.file, now=now, confirm_sha256=args.confirm_sha256)
            else:
                result = status(cache, now=now)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (CatalogError, OSError, ValueError, TypeError, RuntimeError):
        # Never print attacker-controlled file contents or exception strings.
        print("Catalog operation refused; verify local file, pinned key, cache and time.",
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
