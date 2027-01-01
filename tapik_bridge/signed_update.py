"""Opt-in Ed25519 trust boundary for GitHub release metadata (TSLS pilot)."""
import base64
import binascii
import json
import os
import re
import time

MAX_METADATA = 256 * 1024
COMPONENTS = {"server": ".zip", "windows": ".zip", "linux": ".zip", "android": ".apk", "chrome": ".zip"}
_VERSION = re.compile(r"(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})", re.ASCII)


class TrustError(ValueError):
    """Metadata or locally configured trust policy is unacceptable."""


def version_tuple(value):
    if not isinstance(value, str) or not _VERSION.fullmatch(value):
        raise TrustError("expected strict x.y.z release version")
    return tuple(map(int, value.split(".")))


def _pairs(items):
    obj = {}
    for key, val in items:
        if key in obj:
            raise TrustError("duplicate JSON key")
        obj[key] = val
    return obj


def decode_json(data):
    if not isinstance(data, bytes) or len(data) > MAX_METADATA:
        raise TrustError("metadata exceeds size limit")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(TrustError("invalid JSON constant")))
    except (UnicodeError, ValueError) as error:
        raise TrustError("invalid strict JSON") from error


def _fields(obj, names):
    if not isinstance(obj, dict) or set(obj) != set(names):
        raise TrustError("unexpected or missing metadata fields")


def _integer(value, lower, upper):
    return type(value) is int and lower <= value <= upper


def _base64(value, length=None):
    if not isinstance(value, str):
        raise TrustError("invalid base64")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as error:
        raise TrustError("invalid base64") from error
    if base64.b64encode(raw).decode("ascii") != value or (length is not None and len(raw) != length):
        raise TrustError("invalid base64 encoding or length")
    return raw


def load_trust():
    """Absent opt-in permits legacy discovery; configured but invalid always fails closed."""
    path = os.environ.get("TAPIK_UPDATE_TRUST_FILE")
    if path is None:
        return None
    if not os.path.isabs(path):
        raise TrustError("trust file must be an absolute path outside release files")
    try:
        with open(path, "rb") as file:
            policy = decode_json(file.read(MAX_METADATA + 1))
        _fields(policy, {"public_key", "minimum_sequence"})
        if not _integer(policy["minimum_sequence"], 1, 2**53 - 1):
            raise TrustError("invalid minimum release sequence")
        return (_base64(policy["public_key"], 32), policy["minimum_sequence"])
    except OSError as error:
        raise TrustError("cannot read configured trust file") from error


def verify_envelope(data, trust, now=None):
    """Verify raw payload bytes before interpreting fields. No canonicalization ambiguity."""
    envelope = decode_json(data)
    _fields(envelope, {"payload", "signature"})
    raw = _base64(envelope["payload"])
    signature = _base64(envelope["signature"], 64)
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as error:
        raise TrustError("signed updates require cryptography with Ed25519 support") from error
    try:
        Ed25519PublicKey.from_public_bytes(trust[0]).verify(signature, raw)
    except (InvalidSignature, ValueError) as error:
        raise TrustError("release signature is not trusted") from error
    return validate_payload(decode_json(raw), trust[1], now)


def validate_payload(payload, minimum_sequence, now=None):
    """Validate release semantics independently of signing; never grants trust."""
    _fields(payload, {"schema", "product", "channel", "sequence", "issued_at", "expires_at", "version", "notes", "files"})
    if type(payload["schema"]) is not int or payload["schema"] != 1 or payload["product"] != "TapikVPN" or payload["channel"] != "stable":
        raise TrustError("invalid product, schema or channel")
    if not _integer(payload["sequence"], minimum_sequence, 2**53 - 1):
        raise TrustError("release sequence below policy floor")
    now = int(time.time()) if now is None else now
    issued, expires = payload["issued_at"], payload["expires_at"]
    if not _integer(issued, 1, now) or not _integer(expires, now + 1, issued + 31 * 86400):
        raise TrustError("release metadata expired, future dated or oversized validity window")
    release = version_tuple(payload["version"])
    if not isinstance(payload["notes"], str) or len(payload["notes"]) > 32768:
        raise TrustError("invalid release notes")
    files = payload["files"]
    if not isinstance(files, dict) or not files or set(files) - COMPONENTS.keys():
        raise TrustError("invalid artifact components")
    names = set()
    for component, entry in files.items():
        _fields(entry, {"component", "version", "name", "size", "sha256"})
        if entry["component"] != component or version_tuple(entry["version"]) > release:
            raise TrustError("artifact component or version mismatch")
        name = entry["name"]
        if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name)
                or not name.endswith(COMPONENTS[component]) or name.lower() in names):
            raise TrustError("invalid or duplicate artifact filename")
        names.add(name.lower())
        if not _integer(entry["size"], 1, 2 * 1024**3):
            raise TrustError("invalid artifact size")
        if not isinstance(entry["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]):
            raise TrustError("invalid artifact SHA-256")
    return payload
