"""Offline TapikPool metadata verification. Does not discover or open routes."""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DOMAIN = b"TAPIKVPN:pool-metadata:v1\x00"
MAX_ENVELOPE = 128 * 1024
MAX_ENTRIES = 256
MAX_AGE = 24 * 60 * 60
ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
TRUST_CLASSES = frozenset({"owned", "managed", "public"})


class CatalogError(ValueError):
    """Metadata rejected; no fallback is implied."""


@dataclass(frozen=True)
class Entry:
    id: str
    trust: str
    expires_at: int


@dataclass(frozen=True)
class Catalog:
    sequence: int
    issued_at: int
    expires_at: int
    digest: str
    entries: tuple[Entry, ...]
    revoked: frozenset[str]


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise CatalogError("duplicate field")
        result[key] = value
    return result


def _object(raw, fields):
    if type(raw) is not dict or raw.keys() != set(fields):
        raise CatalogError("invalid object")
    return raw


def _json(raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise CatalogError("invalid JSON") from exc


def _b64(value):
    if type(value) is not str:
        raise CatalogError("invalid encoding")
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise CatalogError("invalid encoding") from exc


def _int(value):
    if type(value) is not int or not 0 <= value <= 2**63 - 1:
        raise CatalogError("invalid integer")
    return value


def _id(value):
    if type(value) is not str or not ID_RE.fullmatch(value):
        raise CatalogError("invalid identifier")
    return value


def verify_catalog(envelope: bytes, pinned_key: Ed25519PublicKey, *,
                   now: int, last_sequence: int, last_digest: str | None = None) -> Catalog:
    """Verify exact signed payload bytes; caller must persist sequence+digest atomically.

    Use last_sequence=0 on first enrollment. A same-sequence reload is accepted
    only when last_digest matches. The highest accepted sequence cannot be reset
    during a network failure. A new pinned key requires separate trusted enrollment.
    """
    now = _int(now)
    last_sequence = _int(last_sequence)
    if type(envelope) is not bytes or len(envelope) > MAX_ENVELOPE:
        raise CatalogError("invalid envelope size or type")
    if not isinstance(pinned_key, Ed25519PublicKey):
        raise CatalogError("missing pinned key")
    outer = _object(_json(envelope), {"payload", "signature"})
    payload, signature = _b64(outer["payload"]), _b64(outer["signature"])
    try:
        pinned_key.verify(signature, DOMAIN + payload)
    except InvalidSignature as exc:
        raise CatalogError("invalid signature") from exc
    body = _object(_json(payload), {"version", "sequence", "issued_at", "expires_at", "entries", "revoked"})
    if _int(body["version"]) != 1:
        raise CatalogError("unsupported version")
    sequence, issued, expires = map(_int, (body["sequence"], body["issued_at"], body["expires_at"]))
    digest = hashlib.sha256(payload).hexdigest()
    if sequence == 0 or sequence < last_sequence or (sequence == last_sequence and last_digest != digest):
        raise CatalogError("rollback or sequence conflict")
    if not issued <= now < expires or expires - issued > MAX_AGE:
        raise CatalogError("catalog expired or outside validity window")
    entries, revoked = body["entries"], body["revoked"]
    if type(entries) is not list or type(revoked) is not list or max(len(entries), len(revoked)) > MAX_ENTRIES:
        raise CatalogError("invalid catalog length")
    blocked = frozenset(_id(value) for value in revoked)
    if len(blocked) != len(revoked):
        raise CatalogError("duplicate revocation")
    parsed = []
    seen = set()
    for item in entries:
        item = _object(item, {"id", "trust", "expires_at"})
        identifier, trust, entry_expiry = _id(item["id"]), item["trust"], _int(item["expires_at"])
        if identifier in seen or type(trust) is not str or trust not in TRUST_CLASSES:
            raise CatalogError("duplicate identifier or unknown trust")
        if not issued < entry_expiry <= expires:
            raise CatalogError("invalid entry expiry")
        seen.add(identifier)
        parsed.append(Entry(identifier, trust, entry_expiry))
    return Catalog(sequence, issued, expires, digest, tuple(parsed), blocked)


def eligible_ids(catalog: Catalog, *, now: int, enabled: bool,
                 allowed_ids: frozenset[str], local_trust: dict[str, str],
                 allow_public: bool = False, revoked_ids: frozenset[str] = frozenset()) -> tuple[str, ...]:
    """Return only locally authorized, non-revoked metadata identifiers.

    This never performs a connection, probes an endpoint, or authorizes a route.
    A signature does not establish safety of a provider.
    """
    now = _int(now)
    if enabled is not True or not catalog.issued_at <= now < catalog.expires_at:
        return ()
    return tuple(entry.id for entry in catalog.entries
                 if entry.id in allowed_ids
                 and entry.id not in revoked_ids and entry.id not in catalog.revoked
                 and entry.trust == local_trust.get(entry.id)
                 and now < entry.expires_at
                 and (entry.trust != "public" or allow_public is True))
