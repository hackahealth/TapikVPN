#!/usr/bin/env python3
"""Build one deterministic, standalone TapikVPN distribution from published artifacts.

This deliberately does not build, sign, deploy or change any platform package or
OTA metadata. Run after the per-platform release artifacts have been verified.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
STAMP = (2026, 1, 1, 0, 0, 0)
VERSION = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
SHA = re.compile(r"[0-9a-f]{64}\Z")
PLATFORMS = {
    "server": ("TapikBridge-server", "zip", "TapikBridge/tapik_bridge/__init__.py", "__version__"),
    "windows": ("TapikVPN-windows", "zip", "vpn_client.py", "CLIENT_VERSION"),
    "linux": ("TapikVPN-linux", "zip", "TapikVPN-linux/tapik_bridge/linux_client.py", "CLIENT_VERSION"),
    "android": ("TapikVPN-android", "apk", "AndroidManifest.xml", None),
}
MAX_METADATA = 1024 * 1024
MAX_ARTIFACT = 512 * 1024 * 1024
MAX_BUNDLE = 5 * MAX_ARTIFACT + 16 * MAX_METADATA
CHUNK = 1024 * 1024


class BundleError(ValueError):
    """Release inputs or immutable destination did not pass verification."""


def _pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise BundleError("duplicate JSON field")
        value[key] = item
    return value


def _json(raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise BundleError("invalid JSON metadata") from exc


def _version(value):
    if type(value) is not str or not re.fullmatch(VERSION, value):
        raise BundleError("invalid release version")
    return tuple(map(int, value.split(".")))


def _regular(path):
    if path.is_symlink() or not path.is_file():
        raise BundleError(f"missing or unsafe release file: {path.name}")
    return path


def _metadata(path):
    with _regular(path).open("rb") as stream:
        data = stream.read(MAX_METADATA + 1)
    if not data or len(data) > MAX_METADATA:
        raise BundleError(f"invalid metadata length: {path.name}")
    return data


def _hash(path, limit=MAX_ARTIFACT):
    digest = hashlib.sha256()
    size = 0
    with _regular(path).open("rb") as stream:
        while chunk := stream.read(CHUNK):
            size += len(chunk)
            if size > limit:
                raise BundleError(f"artifact exceeds size limit: {path.name}")
            digest.update(chunk)
    if size == 0:
        raise BundleError(f"empty artifact: {path.name}")
    return digest.hexdigest(), size


def _record(data):
    return {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


def _sums(raw):
    result = {}
    try:
        lines = raw.decode("ascii").splitlines()
    except UnicodeError as exc:
        raise BundleError("invalid checksum encoding") from exc
    for line in lines:
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9_.-]+)", line)
        if not match or match[2] in result:
            raise BundleError("malformed or duplicate checksum entry")
        result[match[2]] = match[1]
    return result


def _safe_member(info):
    # These are nested packages, never extracted by this builder. Reject
    # structurally ambiguous entries regardless so downstream extraction is safer.
    name = info.filename.rstrip("/")
    path = PurePosixPath(name)
    mode = info.external_attr >> 16
    if (not name or info.filename.endswith("//") or name.startswith("/") or "\\" in name or ":" in name
            or any(part in ("", ".", "..") for part in name.split("/"))
            or path.is_absolute() or stat.S_ISLNK(mode)):
        raise BundleError("unsafe path or symbolic link inside artifact")


def _embedded(path, member, field, version):
    try:
        with zipfile.ZipFile(path) as archive:
            names = set()
            for info in archive.infolist():
                _safe_member(info)
                if info.filename in names:
                    raise BundleError(f"duplicate nested member: {path.name}")
                names.add(info.filename)
            if member not in names:
                raise BundleError(f"missing embedded metadata: {path.name}")
            if field is None:
                # Binary AndroidManifest.xml is not parsed here. APK version
                # and signer must already have been independently verified.
                if archive.getinfo(member).file_size == 0:
                    raise BundleError("empty Android manifest")
                return
            if archive.getinfo(member).file_size > MAX_METADATA:
                raise BundleError("embedded metadata exceeds size limit")
            raw = archive.read(member)
            if field == "chrome-version":
                data = _json(raw)
                actual = data.get("version") if type(data) is dict else None
            else:
                try:
                    text = raw.decode("utf-8")
                except UnicodeError as exc:
                    raise BundleError("invalid embedded version encoding") from exc
                matches = re.findall(r"(?m)^" + re.escape(field) + r'\s*=\s*"([^"]+)"\s*$', text)
                actual = matches[0] if len(matches) == 1 else None
            if actual != version:
                raise BundleError(f"embedded version mismatch: {path.name}")
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        raise BundleError(f"invalid artifact archive: {path.name}") from exc


def _verify(downloads):
    manifest_raw = _metadata(downloads / "latest.json")
    sums_raw = _metadata(downloads / "SHA256SUMS.txt")
    manifest = _json(manifest_raw)
    if type(manifest) is not dict or set(manifest) != {"version", "notes", "files"}:
        raise BundleError("unsupported release manifest schema")
    top = _version(manifest["version"])
    if type(manifest["notes"]) is not str or not manifest["notes"].strip():
        raise BundleError("release notes missing")
    files = manifest["files"]
    if type(files) is not dict or set(files) != set(PLATFORMS):
        raise BundleError("unexpected or missing platform entry")
    sums = _sums(sums_raw)
    artifacts = []
    for platform, (prefix, ext, member, field) in PLATFORMS.items():
        item = files[platform]
        if type(item) is not dict or set(item) != {"name", "version", "sha256", "size"}:
            raise BundleError("invalid platform entry")
        _version(item["version"])
        expected = f"{prefix}-{item['version']}.{ext}"
        if item["name"] != expected or type(item["sha256"]) is not str or not SHA.fullmatch(item["sha256"]):
            raise BundleError("unsafe filename or invalid digest")
        if type(item["size"]) is not int or not 0 < item["size"] <= MAX_ARTIFACT:
            raise BundleError("invalid published artifact size")
        path = downloads / expected
        if sums.get(expected) != item["sha256"] or _hash(path) != (item["sha256"], item["size"]):
            raise BundleError(f"published size/hash mismatch: {expected}")
        _embedded(path, member, field, item["version"])
        artifacts.append({"platform": platform, **item})
    if top != max(_version(item["version"]) for item in artifacts):
        raise BundleError("manifest version disagrees with newest OTA platform")
    chrome_names = [n for n in sums if re.fullmatch(r"TapikVPN-chrome-" + VERSION + r"\.zip", n)]
    if len(chrome_names) != 1:
        raise BundleError("one exact Chrome package checksum is required")
    name = chrome_names[0]
    version = name.removeprefix("TapikVPN-chrome-").removesuffix(".zip")
    _version(version)
    digest, size = _hash(downloads / name)
    if digest != sums[name]:
        raise BundleError("Chrome checksum mismatch")
    _embedded(downloads / name, "manifest.json", "chrome-version", version)
    artifacts.append({"platform": "chrome", "name": name, "version": version, "sha256": digest, "size": size})
    if set(sums) != {item["name"] for item in artifacts}:
        raise BundleError("unexpected checksum entry")
    return manifest, manifest_raw, sums_raw, artifacts


def _readme(manifest, artifacts):
    table = "\n".join(f"| {a['platform']} | {a['version']} | {a['name']} |" for a in artifacts)
    return f"""# TapikVPN standalone bundle {manifest['version']}

This ZIP contains the originally published platform archives, not rebuilt copies.
It is an optional one-file distribution, **not** an OTA update artifact.

| Platform | Published version | File |
|---|---|---|
{table}

Published release notes: {manifest['notes']}

## Install the relevant platform only

- Bridge, Windows and Linux: use the supplied ZIP and its own installer/README.
  The Linux GUI is optional only if its actual launcher is in that Linux ZIP;
  the normal CLI/service remains independently usable.
- Android: install its APK on a compatible device. This bundle checks published
  bytes, SHA-256 and size; APK signing, embedded Android version and actual
  installation are independently validated by the platform release process.
- Chrome: unzip and load the extension using Chrome's developer-mode
  Load unpacked mechanism. Updating an unpacked extension remains manual;
  this is not a Chrome Web Store package or automatic updater.
- No new provider, route, lockdown, Emergency Connect, direct DNS or external
  issue reporting capability is activated merely by distributing this bundle.
  Refer to versioned release notes for the implemented scope and limitations.

Use SHA256SUMS.txt to independently check the platform binaries and
BUNDLE-SHA256SUMS.txt to check all entries except that checksum file itself.
latest.json is preserved exactly for reference. Do not feed this outer ZIP
to the Bridge, Android or desktop updater and do not add it to latest.json.

## راهنما

این فایل یک بسته جمع‌بندی مستقل است، نه فایل به‌روزرسانی خودکار.
فقط بسته متناسب با دستگاه را باز و طبق راهنمای همان نسخه نصب کنید.
افزونه Chrome به‌صورت unpacked نصب و دستی به‌روز می‌شود.
وجود فایل در این بسته به معنای فعال‌شدن اتصال اضطراری، DNS مستقیم یا
تأیید عملی ارائه‌دهنده و شبکه نیست. صحت فایل‌ها با SHA-256 بررسی شود.
""".encode("utf-8")


def _info(name, size):
    info = zipfile.ZipInfo(name, STAMP)
    info.compress_type = zipfile.ZIP_STORED   # original ZIP/APK is already compressed
    info.create_system = 3
    info.external_attr = 0o100644 << 16
    info.file_size = size
    return info


def _write_artifact(archive, path, record):
    digest = hashlib.sha256()
    size = 0
    with _regular(path).open("rb") as source, archive.open(_info(record["name"], record["size"]), "w") as target:
        while chunk := source.read(CHUNK):
            size += len(chunk)
            if size > record["size"]:
                raise BundleError(f"artifact changed during build: {path.name}")
            digest.update(chunk)
            target.write(chunk)
    if size != record["size"] or digest.hexdigest() != record["sha256"]:
        raise BundleError(f"artifact changed during build: {path.name}")


def build_bundle(downloads: Path, output_dir: Path) -> Path:
    downloads = Path(downloads)
    output_dir = Path(output_dir)
    if not output_dir.is_dir():
        raise BundleError("output directory must already exist")
    manifest, manifest_raw, sums_raw, artifacts = _verify(downloads)
    metadata = {"latest.json": manifest_raw, "SHA256SUMS.txt": sums_raw,
                "README-BUNDLE.md": _readme(manifest, artifacts)}
    notes_path = downloads / "RELEASE-NOTES-fa.md"
    if notes_path.exists() or notes_path.is_symlink():
        notes = _metadata(notes_path)
        try:
            notes.decode("utf-8")
        except UnicodeError as exc:
            raise BundleError("invalid release notes encoding") from exc
        metadata[notes_path.name] = notes
    bundle_manifest = {"schema": 1, "bundle_version": manifest["version"], "artifacts": artifacts,
                       "metadata": {name: _record(data) for name, data in sorted(metadata.items())}}
    metadata["bundle-manifest.json"] = (json.dumps(bundle_manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    checksums = {name: _record(data)["sha256"] for name, data in metadata.items()}
    checksums.update({item["name"]: item["sha256"] for item in artifacts})
    metadata["BUNDLE-SHA256SUMS.txt"] = "".join(f"{digest}  {name}\n" for name, digest in sorted(checksums.items())).encode("ascii")
    target = output_dir / f"TapikVPN-bundle-{manifest['version']}.zip"
    if target.is_symlink():
        raise BundleError("unsafe bundle destination")
    fd, name = tempfile.mkstemp(prefix=".tapik-bundle-", dir=output_dir)
    os.close(fd)
    stage = Path(name)
    try:
        with zipfile.ZipFile(stage, "w", allowZip64=True) as archive:
            for name, data in sorted(metadata.items()):
                archive.writestr(_info(name, len(data)), data)
            for item in sorted(artifacts, key=lambda item: item["name"]):
                _write_artifact(archive, downloads / item["name"], item)
        stage.chmod(0o644)
        if target.exists() or target.is_symlink():
            if target.is_symlink() or _hash(target, MAX_BUNDLE) != _hash(stage, MAX_BUNDLE):
                raise BundleError("refusing to overwrite nonidentical versioned bundle")
        else:
            try:
                os.link(stage, target)  # exclusive, complete-file publication
            except FileExistsError as exc:
                raise BundleError("bundle appeared during build; verify before retrying") from exc
        return target
    finally:
        stage.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--downloads", type=Path, default=ROOT / "downloads")
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        target = build_bundle(args.downloads, args.output_dir)
        digest, size = _hash(target, MAX_BUNDLE)
    except (BundleError, OSError) as exc:
        parser.exit(1, f"bundle refused: {exc}\n")
    print(f"{target}  {size} bytes  {digest}")


if __name__ == "__main__":
    main()
