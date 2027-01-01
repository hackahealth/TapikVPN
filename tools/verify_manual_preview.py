#!/usr/bin/env python3
"""Read-only verifier for a manual-test consolidated preview, not release clearance.

An Actions artifact digest usually describes the outer download wrapper, not
the inner candidate ZIP. Supply the independently authenticated inner digest.
No extraction, execution, signing, network, or public updater writes.
"""
import argparse
import hashlib
import io
import json
import re
import stat
import zipfile
from pathlib import PurePosixPath

SHA = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z")
MAX_META = 1024 * 1024
MAX_COMPONENT = 512 * 1024 * 1024
MAX_BUNDLE = 1024 * 1024 * 1024
FILES = {
    "server": ("TapikBridge-server", "zip", "TapikBridge/tapik_bridge/__init__.py", "__version__"),
    "windows": ("TapikVPN-windows", "zip", "vpn_client.py", "CLIENT_VERSION"),
    "linux": ("TapikVPN-linux", "zip", "TapikVPN-linux/tapik_bridge/linux_client.py", "CLIENT_VERSION"),
    "chrome": ("TapikVPN-chrome", "zip", "manifest.json", "chrome"),
    "android": ("TapikVPN-android", "apk", "AndroidManifest.xml", None),
    "ios-source": ("TapikVPN-ios-source-only", "zip", "ios/README.md", None),
}
METADATA = {"preview-updater-manifest.json", "bundle-manifest.json", "SHA256SUMS.txt", "PREVIEW.txt"}
OTA_KINDS = {"android", "server", "linux", "windows"}


class VerificationError(ValueError):
    """Candidate failed structural, digest or declared approval verification."""


def require(condition, message):
    if not condition:
        raise VerificationError(message)


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate JSON field")
        result[key] = value
    return result


def json_object(raw):
    def bad_constant(_):
        raise VerificationError("non-standard JSON constant")
    try:
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                            parse_constant=bad_constant)
        require(type(result) is dict, "JSON object required")
        return result
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise VerificationError("invalid JSON metadata") from exc


def exact_keys(value, expected, message):
    require(type(value) is dict and set(value) == expected, message)


def valid_token(value, pattern):
    return type(value) is str and bool(pattern.fullmatch(value))


def verify_names(archive, limit):
    names = {}
    total = 0
    for info in archive.infolist():
        name = info.filename
        path = name.rstrip("/")
        require(path and not name.endswith("//") and not path.startswith("/")
                and "\\" not in path and ":" not in path
                and not any(p in ("", ".", "..") for p in path.split("/"))
                and not PurePosixPath(path).is_absolute()
                and not stat.S_ISLNK(info.external_attr >> 16)
                and not (info.flag_bits & 1), "unsafe archive member")
        require(name not in names, "duplicate archive member")
        require(len(names) < 20000, "too many archive members")
        names[name] = info
        total += info.file_size
        require(total <= limit, "archive exceeds expanded size limit")
    return names


def read_member(archive, names, name, limit, nonempty=True):
    require(name in names, "missing archive member: " + name)
    info = names[name]
    require(not info.is_dir() and 0 <= info.file_size <= limit, "invalid member size")
    with archive.open(info) as src:
        raw = src.read(limit + 1)
    require(len(raw) == info.file_size and len(raw) <= limit and (len(raw) > 0 or not nonempty),
            "member length mismatch")
    return raw


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def sums(raw):
    try:
        lines = raw.decode("ascii").splitlines()
    except UnicodeError as exc:
        raise VerificationError("invalid checksum encoding") from exc
    result = {}
    for line in lines:
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9_.-]+)", line)
        require(match is not None and match[2] not in result, "invalid/duplicate checksum row")
        result[match[2]] = match[1]
    return result


def nested(raw, platform, version):
    _, _, member, field = FILES[platform]
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = verify_names(archive, 2 * MAX_COMPONENT)
        data = read_member(archive, names, member, MAX_META)
        if field == "chrome":
            require(json_object(data).get("version") == version, "embedded Chrome version mismatch")
        elif field:
            try:
                versions = re.findall(r"(?m)^" + re.escape(field) + r'\s*=\s*"([^"]+)"\s*$',
                                      data.decode("utf-8"))
            except UnicodeError as exc:
                raise VerificationError("invalid embedded version encoding") from exc
            require(versions == [version], "embedded Python version mismatch")
        elif platform == "ios-source":
            require(not any(any(p.endswith((".ipa", ".app")) for p in n.split("/"))
                            for n in names), "iOS source-only archive contains installable artifact")
        # APK binary version/signature are not authenticated by this function.
        # Local Android SDK apksigner/aapt/zipalign remains compulsory.


def hash_file(fileobj):
    fileobj.seek(0)
    hasher, total = hashlib.sha256(), 0
    while chunk := fileobj.read(1024 * 1024):
        total += len(chunk)
        require(total <= MAX_BUNDLE, "bundle exceeds byte limit")
        hasher.update(chunk)
    return hasher.hexdigest()


def verify(fileobj, *, sha256, version, source, packaging, request, android_code, android_signer):
    require(valid_token(sha256, SHA) and valid_token(version, VERSION)
            and all(valid_token(x, COMMIT) for x in (source, packaging, request))
            and len({source, packaging, request}) == 3
            and type(android_code) is int and android_code > 0
            and valid_token(android_signer, SHA), "invalid independently approved expectation")
    require(hash_file(fileobj) == sha256, "outer preview ZIP digest mismatch")
    fileobj.seek(0)
    try:
        with zipfile.ZipFile(fileobj) as archive:
            names = verify_names(archive, MAX_BUNDLE)
            meta = json_object(read_member(archive, names, "bundle-manifest.json", MAX_META))
            exact_keys(meta, {"source", "packaging_source", "request_commit", "candidate",
                              "android_version_code", "android_signer_sha256", "channel",
                              "files", "feature_support"}, "unexpected preview metadata schema")
            require(meta["source"] == source and meta["packaging_source"] == packaging
                    and meta["request_commit"] == request and meta["candidate"] == version
                    and type(meta["android_version_code"]) is int
                    and meta["android_version_code"] == android_code
                    and meta["android_signer_sha256"] == android_signer
                    and meta["channel"] == "manual-preview-not-public-update",
                    "candidate differs from independently approved metadata")
            require(type(meta["feature_support"]) is dict, "invalid feature metadata")
            entries = meta["files"]
            exact_keys(entries, set(FILES), "wrong preview component set")
            ota = json_object(read_member(archive, names, "preview-updater-manifest.json", MAX_META))
            exact_keys(ota, {"version", "notes", "files"}, "invalid preview updater schema")
            require(ota["version"] == version and type(ota["notes"]) is str
                    and "PREVIEW" in ota["notes"] and "not public updater channel" in ota["notes"],
                    "preview updater metadata lacks manual-only marker")
            exact_keys(ota["files"], OTA_KINDS, "wrong preview updater components")
            require(ota["files"] == {k: entries[k] for k in OTA_KINDS},
                    "preview updater and bundle manifests disagree")
            notice = read_member(archive, names, "PREVIEW.txt", MAX_META)
            require(b"AUTHORIZED TEST CANDIDATE ONLY" in notice
                    and b"No production deployment or auto-update publication." in notice,
                    "missing manual preview limitation")
            checks = sums(read_member(archive, names, "SHA256SUMS.txt", MAX_META))
            allowed = set(METADATA)
            for platform, (prefix, ext, _, _) in FILES.items():
                entry = entries[platform]
                exact_keys(entry, {"name", "version", "size", "sha256"}, "invalid component record")
                name = f"{prefix}-{version}.{ext}"
                require(entry["name"] == name and entry["version"] == version
                        and valid_token(entry["sha256"], SHA)
                        and type(entry["size"]) is int and 0 < entry["size"] <= MAX_COMPONENT,
                        "incorrect component name/version/size/hash")
                allowed.add(name)
                require(checks.get(name) == entry["sha256"], "component checksum records disagree")
                raw = read_member(archive, names, name, entry["size"])
                require(len(raw) == entry["size"] and digest(raw) == entry["sha256"],
                        "component size/hash mismatch")
                nested(raw, platform, version)
            require(set(names) == allowed, "unexpected preview file (including public latest.json)")
            require(set(checks) == allowed - METADATA, "unexpected checksum entry")
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        raise VerificationError("invalid ZIP archive") from exc
    require(hash_file(fileobj) == sha256, "outer preview ZIP changed during verification")
    return {
        "candidate": version, "source": source, "packaging": packaging, "request": request,
        "channel": "manual-preview-not-public-update", "outer_sha256": sha256,
        "verified_components": 6, "android_declared_signer_sha256": android_signer,
        "android_cryptographic_signature_verified": False,
        "public_release_cleared": False,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("preview_zip")
    for name in ("sha256", "version", "source", "packaging", "request", "android-signer"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--android-code", required=True, type=int)
    args = parser.parse_args(argv)
    fields = vars(args)
    path = fields.pop("preview_zip")
    try:
        with open(path, "rb") as handle:
            result = verify(handle, **fields)
    except (VerificationError, OSError) as exc:
        parser.exit(1, f"Preview refused: {exc}\n")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
