"""Offline TSLS pilot signer. Explicitly supplied Ed25519 key; no key generation or publication."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time

from . import signed_update as su

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]


def _b64(value):
    return base64.b64encode(value).decode("ascii")


def _within(path, directory):
    return path == directory or directory in path.parents


def _read_key(path, artifact_dir):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    path = Path(path)
    if not path.is_absolute() or path.is_symlink():
        raise su.TrustError("key must be an absolute, non-symlink external path")
    path = path.resolve(strict=True)
    if _within(path, REPOSITORY_ROOT) or _within(path, artifact_dir):
        raise su.TrustError("signing key must remain outside repository and artifact directory")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode):
            raise su.TrustError("signing key must be a regular file")
        if os.name == "posix" and metadata.st_mode & 0o077:
            raise su.TrustError("signing key permissions must deny group/other")
        raw = stream.read(16385)
        if len(raw) > 16384:
            raise su.TrustError("signing key exceeds size limit")
    # Unencrypted local PEM for test/offline use only; no passphrases in CLI arguments.
    key = serialization.load_pem_private_key(raw, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise su.TrustError("expected an Ed25519 private key")
    return key


def _read_meta(path):
    with Path(path).open("rb") as stream:
        return su.decode_json(stream.read(su.MAX_METADATA + 1))


def _verify_artifact(directory, entry):
    path = directory / entry["name"]
    if path.is_symlink() or not path.is_file():
        raise su.TrustError(f"artifact is missing or not a regular file: {entry['name']}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size != entry["size"]:
            raise su.TrustError(f"artifact size mismatch: {entry['name']}")
        digest = hashlib.sha256()
        size = 0
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            if size > entry["size"]:
                raise su.TrustError(f"artifact grew while reading: {entry['name']}")
            digest.update(chunk)
        after = os.fstat(stream.fileno())
        if (size != entry["size"] or digest.hexdigest() != entry["sha256"] or
                before.st_mtime_ns != after.st_mtime_ns or before.st_size != after.st_size):
            raise su.TrustError(f"artifact SHA-256 or size mismatch: {entry['name']}")


def build_envelope(manifest_path, artifact_dir, key_path, sequence, issued_at, expires_at, now=None):
    """Verify every named artifact against the approved legacy manifest, then sign deterministic bytes."""
    from cryptography.hazmat.primitives import serialization

    now = int(time.time()) if now is None else now
    directory = Path(artifact_dir).resolve(strict=True)
    if not directory.is_dir():
        raise su.TrustError("artifact directory must exist")
    legacy = _read_meta(manifest_path)
    su._fields(legacy, {"version", "notes", "files"})
    if not isinstance(legacy["files"], dict):
        raise su.TrustError("legacy artifact list is not an object")
    files = {}
    for component, entry in legacy["files"].items():
        su._fields(entry, {"version", "name", "size", "sha256"})
        files[component] = dict(entry, component=component)
    payload = {"schema": 1, "product": "TapikVPN", "channel": "stable", "sequence": sequence,
               "issued_at": issued_at, "expires_at": expires_at, "version": legacy["version"],
               "notes": legacy["notes"], "files": files}
    su.validate_payload(payload, 1, now)
    for entry in files.values():
        _verify_artifact(directory, entry)
    key = _read_key(key_path, directory)
    # Explicit stable serialization for producer reproducibility. The existing verifier checks the
    # exact signed bytes. Schema/product/channel are included in that signed data.
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    signature = key.sign(raw)
    envelope = json.dumps({"payload": _b64(raw), "signature": _b64(signature)}, sort_keys=True,
                          separators=(",", ":")).encode("ascii") + b"\n"
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    su.verify_envelope(envelope, (public, sequence), now)  # structural roundtrip, not a separate trust decision
    return envelope


def write_output(path, envelope):
    """Publish locally without replacing any existing path. No network or repository writes."""
    path = Path(path)
    if _within(path.parent.resolve(strict=True), REPOSITORY_ROOT):
        raise su.TrustError("output must be outside the repository")
    if path.name != "latest.signed.json":
        raise su.TrustError("output must be named latest.signed.json")
    # Use a same-directory temporary file plus exclusive hard-link publication on POSIX/NTFS.
    # An unsupported filesystem fails rather than permitting overwrite or partial output.
    import tempfile
    fd, tmp = tempfile.mkstemp(prefix=".tsls-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(envelope)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(tmp, path)
    finally:
        os.unlink(tmp)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, help="approved legacy latest.json")
    parser.add_argument("--artifacts", required=True, help="directory containing immutable release artifacts")
    parser.add_argument("--private-key", required=True, help="external locally supplied test/offline Ed25519 PEM key")
    parser.add_argument("--sequence", required=True, type=int)
    parser.add_argument("--issued-at", required=True, type=int, help="explicit Unix seconds")
    parser.add_argument("--expires-at", required=True, type=int, help="explicit Unix seconds")
    parser.add_argument("--output", required=True, help="new latest.signed.json; never overwritten")
    args = parser.parse_args(argv)
    try:
        envelope = build_envelope(args.manifest, args.artifacts, args.private_key,
                                  args.sequence, args.issued_at, args.expires_at)
        write_output(args.output, envelope)
    except (OSError, TypeError, ValueError, ImportError):
        # Do not expose private-key paths, bytes, or library exception details in output.
        print("Signing failed: check approved metadata, artifacts, key policy, clock and output path.", file=sys.stderr)
        return 1
    print("Signed metadata created locally; publication is a separate, authorized operation.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
