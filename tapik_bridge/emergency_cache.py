"""POSIX-only, offline user-owned cache for verified TapikPool metadata."""
from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import json
import os
import stat
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .emergency_pool import CatalogError, MAX_ENVELOPE, verify_catalog

try:
    import fcntl
except ImportError:  # Never silently weaken Windows ACL/locking requirements.
    fcntl = None

MAX_STATE = MAX_ENVELOPE * 2 + 1024
STATE_FILE = "catalog-state.json"
LOCK_FILE = "catalog.lock"


def fingerprint(key: Ed25519PublicKey) -> str:
    if not isinstance(key, Ed25519PublicKey):
        raise CatalogError("missing pinned key")
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()


def _require_posix():
    if os.name != "posix" or fcntl is None or not hasattr(os, "O_NOFOLLOW"):
        raise CatalogError("secure POSIX cache unavailable on this platform")


def _secure(fd, mode, *, directory=False):
    st = os.fstat(fd)
    is_type = stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode)
    if (not is_type or st.st_uid != os.geteuid()
            or stat.S_IMODE(st.st_mode) != mode
            or (not directory and st.st_nlink != 1)):
        raise CatalogError("unsafe cache path, owner or permissions")


def _now(value):
    if type(value) is not int or not 0 <= value <= 2**63-1:
        raise CatalogError("invalid trusted time")
    return value


def _unique_fields(pairs):
    data = {}
    for key, value in pairs:
        if key in data:
            raise CatalogError("duplicate state field")
        data[key] = value
    return data


class CatalogCache:
    """Caller supplies a user-chosen directory and independently trusted key.

    The directory must be dedicated to this cache, not shared with other users.
    A missing/corrupt state never triggers automatic enrollment.
    """

    def __init__(self, directory, key: Ed25519PublicKey):
        _require_posix()
        self.directory = os.fspath(directory)
        self.key = key
        self.pin = fingerprint(key)

    @classmethod
    def enroll(cls, directory, key: Ed25519PublicKey, *, now: int):
        """Explicit first enrollment. Refuse any existing directory."""
        cache = cls(directory, key)
        now = _now(now)
        try:
            os.mkdir(cache.directory, 0o700)
            # The parent path belongs to the user. Its directory entry must also
            # survive a crash; fsync it before reporting enrollment success.
            parent = os.path.dirname(os.path.abspath(cache.directory))
            parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent_fd)
            finally:
                os.close(parent_fd)
            with cache._locked(create=True) as fd:
                cache._write(fd, {"version": 1, "pin":cache.pin, "sequence":0,
                                  "digest":None, "checked_at":now, "envelope":None})
        except OSError as exc:
            raise CatalogError("cache enrollment failed; no automatic recovery") from exc
        return cache

    @contextlib.contextmanager
    def _locked(self, *, create=False):
        # Final directory component must not be a symbolic link. All file
        # operations use its descriptor; there is no pathname replacement race
        # inside the private directory with unrelated users.
        try:
            fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                _secure(fd, 0o700, directory=True)
                flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
                if create:
                    flags |= os.O_CREAT | os.O_EXCL
                lock_fd = os.open(LOCK_FILE, flags, 0o600, dir_fd=fd)
                try:
                    _secure(lock_fd, 0o600)
                    fcntl.flock(lock_fd, fcntl.LOCK_EX)
                    yield fd
                finally:
                    os.close(lock_fd)
            finally:
                os.close(fd)
        except OSError as exc:
            raise CatalogError("cache unavailable; do not reset or bypass") from exc

    def _read(self, fd):
        file_fd = os.open(STATE_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(file_fd, "rb") as stream:
            _secure(stream.fileno(), 0o600)
            raw = stream.read(MAX_STATE + 1)
        if len(raw) > MAX_STATE:
            raise CatalogError("cache too large")
        try:
            state = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise CatalogError("corrupt cache; do not reset") from exc
        if type(state) is not dict or set(state) != {"version","pin","sequence","digest","checked_at","envelope"}:
            raise CatalogError("invalid cache schema")
        if type(state["version"]) is not int or state["version"] != 1 or state["pin"] != self.pin:
            raise CatalogError("cache key pin or version mismatch")
        sequence = _now(state["sequence"])
        checked = _now(state["checked_at"])
        if sequence == 0:
            if state["digest"] is not None or state["envelope"] is not None:
                raise CatalogError("invalid unenrolled metadata state")
            return state, None
        if type(state["envelope"]) is not str or type(state["digest"]) is not str:
            raise CatalogError("invalid cached envelope")
        try:
            envelope = base64.b64decode(state["envelope"], validate=True)
        except (ValueError, binascii.Error) as exc:
            raise CatalogError("corrupt cached envelope") from exc
        # Validate old cache at its previously accepted time even if currently
        # expired, so an invalid state can never be replaced by a new download.
        catalog = verify_catalog(envelope, self.key, now=checked,
                                 last_sequence=sequence, last_digest=state["digest"])
        if catalog.sequence != sequence or catalog.digest != state["digest"]:
            raise CatalogError("cached replay state mismatch")
        return state, envelope

    @staticmethod
    def _write(fd, state):
        data = json.dumps(state, separators=(",", ":"), sort_keys=True).encode()
        if len(data) > MAX_STATE:
            raise CatalogError("cache too large")
        name = "catalog-" + uuid.uuid4().hex + ".tmp"
        file_fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                          0o600, dir_fd=fd)
        try:
            with os.fdopen(file_fd, "wb") as stream:
                _secure(stream.fileno(), 0o600)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, STATE_FILE, src_dir_fd=fd, dst_dir_fd=fd)
            os.fsync(fd)
        finally:
            try:
                os.unlink(name, dir_fd=fd)
            except FileNotFoundError:
                pass

    def preview(self, envelope: bytes, *, now: int):
        """Verify a candidate using existing replay and pin state without writing."""
        now = _now(now)
        with self._locked() as fd:
            state, _ = self._read(fd)
            if now < state["checked_at"]:
                raise CatalogError("trusted time moved backwards")
            return verify_catalog(envelope, self.key, now=now,
                                  last_sequence=state["sequence"], last_digest=state["digest"])

    def accept(self, envelope: bytes, *, now: int):
        """Verify and persist a signed envelope under a single process lock."""
        now = _now(now)
        with self._locked() as fd:
            state, _ = self._read(fd)
            if now < state["checked_at"]:
                raise CatalogError("trusted time moved backwards")
            catalog = verify_catalog(envelope, self.key, now=now,
                                     last_sequence=state["sequence"], last_digest=state["digest"])
            self._write(fd, {"version":1, "pin":self.pin, "sequence":catalog.sequence,
                             "digest":catalog.digest, "checked_at":now,
                             "envelope":base64.b64encode(envelope).decode("ascii")})
            return catalog

    def load(self, *, now: int):
        """Revalidate cached metadata. Expired, missing or corrupt state fails closed."""
        now = _now(now)
        with self._locked() as fd:
            state, envelope = self._read(fd)
            if now < state["checked_at"]:
                raise CatalogError("trusted time moved backwards")
            if envelope is None:
                raise CatalogError("no verified catalog cached")
            return verify_catalog(envelope, self.key, now=now,
                                  last_sequence=state["sequence"], last_digest=state["digest"])
