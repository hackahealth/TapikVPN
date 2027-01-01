"""Offline TapikPool opaque-ID to explicitly approved locally saved profile policy.

This policy never downloads/probes endpoints, imports configurations, talks to a
provider, or starts a VPN. The embedding app must supply its authoritative local
profile registry and current local revocations, not data from a catalog or URL.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import json
import math
import secrets
import threading
import time
import uuid

from .emergency_cache import CatalogCache
from .emergency_pool import CatalogError, ID_RE, MAX_ENTRIES, TRUST_CLASSES, eligible_ids

CONSENT_SECONDS = 60
MAX_PROFILE_BYTES = 256 * 1024
MAX_LOCAL_PROFILES = 4096


def _opaque_id(value):
    if type(value) is not str or not ID_RE.fullmatch(value):
        raise CatalogError("invalid opaque catalog identifier")
    return value


def _profile_id(value):
    # Stable opaque local IDs, never a mutable array index, name, host or URI.
    try:
        identifier = uuid.UUID(value) if type(value) is str else None
        if identifier is None or identifier.version != 4 or str(identifier) != value:
            raise ValueError()
        return value
    except (ValueError, AttributeError):
        raise CatalogError("saved profile requires a stable opaque UUID") from None


def _trusted_time(value):
    if type(value) is not int or not 0 <= value <= 2**63 - 1:
        raise CatalogError("invalid trusted time")
    return value


def _revocations(value):
    if type(value) is not frozenset or len(value) > MAX_LOCAL_PROFILES:
        raise CatalogError("current local revocations must be explicitly supplied")
    return frozenset(_opaque_id(item) for item in value)


def _enabled(value):
    if value is not True:
        raise CatalogError("TapikPool profile binding is not enabled")


def _validate_profile_json(value, depth=0):
    if depth > 16:
        raise CatalogError("saved profile is not a bounded local JSON object")
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise CatalogError("invalid saved profile field")
            _validate_profile_json(item, depth + 1)
    elif type(value) is list:
        for item in value:
            _validate_profile_json(item, depth + 1)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise CatalogError("invalid saved profile data type")
    elif type(value) is float and not math.isfinite(value):
        raise CatalogError("invalid saved profile number")


def _snapshot(profiles, identifier, key):
    """Return protocol label and in-process keyed fingerprint; never return configuration."""
    _profile_id(identifier)
    if type(profiles) is not dict or len(profiles) > MAX_LOCAL_PROFILES:
        raise CatalogError("authoritative saved profile registry required")
    profile = profiles.get(identifier)
    if type(profile) is not dict or profile.get("id") != identifier:
        raise CatalogError("selected saved profile is unavailable")
    if sum(type(item) is dict and item.get("id") == identifier for item in profiles.values()) != 1:
        raise CatalogError("ambiguous saved profile identity")
    if type(profile.get("name")) is not str or not profile["name"].strip():
        raise CatalogError("selected saved profile is incomplete")
    protocol = profile.get("protocol")
    if protocol == "Tor Network" and profile.get("use_tun") is True:
        label = "Tor TUN"
    elif protocol == "WireGuard" and type(profile.get("wg_conf")) is str and profile["wg_conf"].strip():
        label = "WireGuard"
    else:
        raise CatalogError("only locally saved Tor TUN or WireGuard profiles are supported")
    # The semantic JSON snapshot includes every locally stored field, including
    # extensions/credentials, but its HMAC is only retained in process memory.
    # It is never displayed, exported or written to a catalog/cache.
    try:
        _validate_profile_json(profile)
        raw = json.dumps(profile, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                         allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, RecursionError, UnicodeError, RuntimeError):
        raise CatalogError("cannot fingerprint saved profile") from None
    if len(raw) > MAX_PROFILE_BYTES:
        raise CatalogError("saved profile exceeds local revision limit")
    return label, hmac.new(key, b"TAPIKVPN:pool-local-profile:v1\x00" + raw, hashlib.sha256).digest()


@dataclass(frozen=True)
class Preview:
    """Redacted information for an affirmative confirmation dialog, not permission."""
    catalog_id: str
    profile_id: str
    protocol: str
    trust: str
    catalog_sequence: int
    expires_at: int


@dataclass(frozen=True)
class AuthorizedSelection:
    """One selection result, not a reusable route credential or tunnel configuration."""
    catalog_id: str
    profile_id: str
    protocol: str
    trust: str
    catalog_sequence: int


@dataclass(frozen=True)
class _Binding:
    profile_id: str
    protocol: str
    trust: str
    revision: bytes = field(repr=False)


@dataclass(frozen=True)
class _Pending:
    preview: Preview
    binding: _Binding
    catalog_digest: str = field(repr=False)
    wall_issued: int
    monotonic_issued: float


class ProfileBindingPolicy:
    """One process-local binding/consent policy around an independently enrolled CatalogCache.

    Existing cache stores verified signed metadata only. Local approvals are
    intentionally ephemeral until a separately protected authenticated mapping
    store and stable local IDs are available; restarts lose approvals and consent.
    """
    def __init__(self, cache: CatalogCache, *, monotonic=time.monotonic):
        if not isinstance(cache, CatalogCache):
            raise CatalogError("verified catalog cache required")
        self._cache = cache
        self._revision_key = secrets.token_bytes(32)
        self._bindings: dict[str, _Binding] = {}
        self._pending: _Pending | None = None
        self._lock = threading.RLock()
        self._monotonic = monotonic  # deterministic test seam, not a remote input

    def _catalog_entry(self, catalog_id, trust, *, now, enabled, allow_public, revoked_ids):
        _enabled(enabled)
        now = _trusted_time(now)
        revoked = _revocations(revoked_ids)
        if type(trust) is not str or trust not in TRUST_CLASSES:
            raise CatalogError("explicit local trust assignment required")
        # load() revalidates current signed envelope, key, sequence and expiry
        # from the durable cache. No stale Catalog object or unsigned metadata
        # supplied by a caller can become a selection authority.
        catalog = self._cache.load(now=now)
        allowed = eligible_ids(catalog, now=now, enabled=True,
                               allowed_ids=frozenset({catalog_id}),
                               local_trust={catalog_id: trust}, allow_public=allow_public,
                               revoked_ids=revoked)
        if allowed != (catalog_id,):
            raise CatalogError("catalog identifier unavailable, revoked or not locally authorized")
        entry = next(item for item in catalog.entries if item.id == catalog_id)
        return catalog, entry

    def approve_binding(self, catalog_id: str, profile_id: str, saved_profiles: dict, *,
                        local_trust: str, operator_approved: bool, enabled: bool,
                        allow_public: bool, revoked_ids: frozenset[str], now: int):
        """Explicit operator approval of the exact saved profile revision for one opaque ID."""
        with self._lock:
            self._pending = None
            _enabled(enabled)
            if operator_approved is not True:
                raise CatalogError("fresh operator approval required")
            catalog_id = _opaque_id(catalog_id)
            profile_id = _profile_id(profile_id)
            if catalog_id not in self._bindings and len(self._bindings) >= MAX_ENTRIES:
                raise CatalogError("local approval limit reached")
            if any(existing_id != catalog_id and binding.profile_id == profile_id
                   for existing_id, binding in self._bindings.items()):
                raise CatalogError("saved profile already bound to a different catalog identifier")
            protocol, revision = _snapshot(saved_profiles, profile_id, self._revision_key)
            self._catalog_entry(catalog_id, local_trust, now=now, enabled=enabled,
                                allow_public=allow_public, revoked_ids=revoked_ids)
            self._bindings[catalog_id] = _Binding(profile_id, protocol, local_trust, revision)

    def remove_binding(self, catalog_id: str, *, operator_approved: bool):
        """Explicit local removal; safe even when signed catalog is expired or feature disabled."""
        with self._lock:
            self._pending = None
            if operator_approved is not True:
                raise CatalogError("fresh operator approval required")
            self._bindings.pop(_opaque_id(catalog_id), None)

    def _current_binding(self, catalog_id, profile_id, saved_profiles, *, now, enabled,
                         allow_public, revoked_ids):
        _enabled(enabled)
        catalog_id = _opaque_id(catalog_id)
        profile_id = _profile_id(profile_id)
        binding = self._bindings.get(catalog_id)
        if binding is None or binding.profile_id != profile_id:
            raise CatalogError("no explicit local approval for this exact profile and catalog identifier")
        protocol, revision = _snapshot(saved_profiles, profile_id, self._revision_key)
        if protocol != binding.protocol or not hmac.compare_digest(revision, binding.revision):
            raise CatalogError("saved profile changed; fresh operator approval required")
        # Read the durable current catalog after the potentially slow local fingerprint.
        catalog, entry = self._catalog_entry(catalog_id, binding.trust, now=now, enabled=enabled,
                                              allow_public=allow_public, revoked_ids=revoked_ids)
        return binding, catalog, entry

    def preview(self, catalog_id: str, selected_profile_id: str, saved_profiles: dict, *,
                enabled: bool, allow_public: bool, revoked_ids: frozenset[str], now: int) -> Preview:
        """One explicitly selected pair; invalidates every earlier preview; no implied permission."""
        with self._lock:
            self._pending = None
            started = self._monotonic()
            binding, catalog, entry = self._current_binding(catalog_id, selected_profile_id, saved_profiles,
                                                             now=now, enabled=enabled, allow_public=allow_public,
                                                             revoked_ids=revoked_ids)
            result = Preview(catalog_id, selected_profile_id, binding.protocol, binding.trust,
                             catalog.sequence, min(catalog.expires_at, entry.expires_at, now + CONSENT_SECONDS))
            pending = _Pending(result, binding, catalog.digest, now, started)
            self._check_consent_time(pending, now)
            self._pending = pending
            return result

    def _check_consent_time(self, pending, now):
        elapsed = self._monotonic() - pending.monotonic_issued
        # Bound consent by both clocks and the shorter actual signed entry/catalog lifetime.
        duration = pending.preview.expires_at - pending.wall_issued
        if not 0 <= elapsed < duration or not pending.wall_issued <= now < pending.preview.expires_at:
            raise CatalogError("profile selection consent expired")

    def cancel(self):
        """Activity cancellation/disconnect/selection changes must invalidate the pending dialog."""
        with self._lock:
            self._pending = None

    def authorize_once(self, preview: Preview, selected_catalog_id: str, selected_profile_id: str,
                       saved_profiles: dict, *, confirmed: bool, enabled: bool,
                       allow_public: bool, revoked_ids: frozenset[str], now: int) -> AuthorizedSelection:
        """Consume one dialog instance, even on denial, replay, stale state or mismatch."""
        with self._lock:
            pending = self._pending
            self._pending = None
            if confirmed is not True or pending is None or preview is not pending.preview:
                raise CatalogError("fresh affirmative one-attempt consent required")
            now = _trusted_time(now)
            self._check_consent_time(pending, now)
            if selected_catalog_id != preview.catalog_id or selected_profile_id != preview.profile_id:
                raise CatalogError("selected profile or catalog identifier changed")
            binding, catalog, _ = self._current_binding(selected_catalog_id, selected_profile_id, saved_profiles,
                                                         now=now, enabled=enabled, allow_public=allow_public,
                                                         revoked_ids=revoked_ids)
            if (binding != pending.binding or catalog.sequence != preview.catalog_sequence
                    or catalog.digest != pending.catalog_digest):
                raise CatalogError("catalog or local approval changed; request a fresh preview")
            self._check_consent_time(pending, now)  # include cache wait and profile hashing time
            return AuthorizedSelection(selected_catalog_id, selected_profile_id, binding.protocol,
                                       binding.trust, catalog.sequence)
