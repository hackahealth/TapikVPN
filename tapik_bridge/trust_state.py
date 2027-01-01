"""Durable opt-in TSLS metadata acceptance journal; explicit owner bootstrap."""
from contextlib import contextmanager
import argparse
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import tempfile

from . import signed_update as su

MAX_SEQUENCE = 2**53 - 1
SCHEMA = """CREATE TABLE trust (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    key_hash TEXT NOT NULL,
    initial_floor INTEGER NOT NULL,
    sequence INTEGER NOT NULL,
    payload_hash TEXT
)"""


def _path():
    configured = os.environ.get("TAPIK_UPDATE_TRUST_FILE")
    if not configured or not os.path.isabs(configured):
        raise su.TrustError("durable trust requires an absolute configured trust file")
    path = Path(configured)
    if path.is_symlink():
        raise su.TrustError("trust file must not be a symbolic link")
    try:
        path = path.resolve(strict=True)
        parent = path.parent
        if not path.is_file() or not parent.is_dir():
            raise su.TrustError("invalid trust file location")
        if os.name == "posix" and (parent.stat().st_mode & 0o022 or path.stat().st_mode & 0o022):
            raise su.TrustError("trust configuration and directory must not be group/other writable")
        return Path(str(path) + ".state.sqlite3")
    except OSError as error:
        raise su.TrustError("trust location unavailable") from error


def _key_hash(trust):
    return hashlib.sha256(trust[0]).hexdigest()


def _sync_parent(path):
    if os.name == "posix":
        fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def initialize(trust):
    """First-time owner bootstrap only; cannot overwrite an existing journal."""
    if trust is None or su.load_trust() != trust:
        raise su.TrustError("trust policy unavailable or changed")
    path = _path()
    fd = None
    tmp = None
    try:
        if path.exists() or path.is_symlink():
            raise su.TrustError("trust journal already exists; reset is forbidden")
        fd, tmp = tempfile.mkstemp(prefix=".tsls-trust-", dir=path.parent)
        os.close(fd)
        fd = None
        db = sqlite3.connect(tmp)
        try:
            db.execute("PRAGMA synchronous = FULL")
            db.execute(SCHEMA)
            db.execute("INSERT INTO trust VALUES (1, ?, ?, ?, NULL)", (_key_hash(trust), trust[1], trust[1] - 1))
            db.commit()
            if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                raise su.TrustError("new trust journal failed validation")
        finally:
            db.close()
        with open(tmp, "rb+") as stream:
            os.fsync(stream.fileno())
        os.link(tmp, path)  # atomic exclusive publication; no truncation/replacement
        _sync_parent(path)
    except (OSError, sqlite3.Error) as error:
        raise su.TrustError("cannot initialize durable trust journal") from error
    finally:
        if fd is not None:
            os.close(fd)
        if tmp is not None:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass


@contextmanager
def _transaction(trust, timeout=5.0):
    """Serialize trust checks across processes; missing or damaged state never recreates."""
    if trust is None or su.load_trust() != trust:
        raise su.TrustError("trust policy unavailable or changed")
    path = _path()
    db = None
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or (os.name == "posix" and info.st_mode & 0o077):
            raise su.TrustError("trust journal must be a protected regular file")
        # URI mode=rw is essential: a missing journal must never become a new database.
        db = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=timeout)
        db.execute("PRAGMA synchronous = FULL")
        db.execute("PRAGMA trusted_schema = OFF")
        db.execute("BEGIN IMMEDIATE")
        if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise su.TrustError("trust journal integrity check failed")
        objects = db.execute("SELECT type,name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").fetchall()
        if objects != [("table", "trust", SCHEMA)]:
            raise su.TrustError("unsupported trust journal schema")
        records = db.execute("SELECT id,key_hash,initial_floor,sequence,payload_hash FROM trust").fetchall()
        if len(records) != 1:
            raise su.TrustError("trust journal must contain exactly one record")
        record_id, key_hash, floor, sequence, digest = records[0]
        if (record_id != 1 or key_hash != _key_hash(trust) or not su._integer(floor, 1, MAX_SEQUENCE)
                or not su._integer(sequence, floor - 1, MAX_SEQUENCE)
                or (sequence == floor - 1 and digest is not None)
                or (sequence >= floor and not (isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest)))):
            raise su.TrustError("trust journal invalid or key rotation not authorized")
        yield db, sequence, digest
        db.commit()
    except (OSError, sqlite3.Error) as error:
        raise su.TrustError("durable trust journal missing, unavailable or corrupt") from error
    finally:
        if db is not None:
            db.close()  # rolls back any uncommitted transaction


def require_ready(trust):
    """Reject bad state before doing network I/O."""
    with _transaction(trust):
        pass


def _accept(data, trust, *, advance):
    # Verification is pure in signed_update; only this boundary persists acceptance.
    # Verify under the lock so a concurrent higher acceptance cannot slip between
    # comparison and commit. A valid discovery is not installation or health evidence.
    with _transaction(trust) as (db, highest, pinned):
        payload = su.verify_envelope(data, trust)
        raw = su._base64(su.decode_json(data)["payload"])
        digest = hashlib.sha256(raw).hexdigest()
        sequence = payload["sequence"]
        if sequence < highest:
            raise su.TrustError("signed release sequence below durable acceptance floor")
        if sequence == highest:
            if pinned is None or digest != pinned:
                raise su.TrustError("signed release conflicts with accepted sequence")
            return payload  # idempotent retry of exactly the same signed payload
        if not advance:
            raise su.TrustError("signed release was not accepted by discovery")
        db.execute("UPDATE trust SET sequence=?,payload_hash=? WHERE id=1", (sequence, digest))
        return payload


def accept_discovery(data, trust):
    return _accept(data, trust, advance=True)


def verify_current(data, trust):
    return _accept(data, trust, advance=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["init"], help="explicit first-time bootstrap; never reset")
    parser.parse_args(argv)
    try:
        initialize(su.load_trust())
    except su.TrustError:
        print("Trust bootstrap failed: check protected trust policy and existing journal; no reset attempted.", file=sys.stderr)
        return 1
    print("Durable update trust initialized. Preserve this journal; no release accepted or installed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
