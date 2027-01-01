#!/usr/bin/env python3
"""Builds the release files in downloads/ and writes latest.json and SHA256SUMS.txt.

    python tools/build_release.py [--notes "..."] [--apk path/to/signed.apk] [--android-only]

Versions come from the sources (tapik_bridge.__version__, vpn_client.CLIENT_VERSION, linux_client.CLIENT_VERSION,
chrome-extension/manifest.json, android versionName). Zips are reproducible: sorted members, fixed timestamps.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOWNLOADS = ROOT / "downloads"
STAMP = (2026, 1, 1, 0, 0, 0)


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def versions():
    return {
        "server": re.search(r'__version__\s*=\s*"([^"]+)"', read("tapik_bridge/__init__.py")).group(1),
        "windows": re.search(r'CLIENT_VERSION\s*=\s*"([^"]+)"', read("vpn_client.py")).group(1),
        "linux": re.search(r'CLIENT_VERSION\s*=\s*"([^"]+)"', read("tapik_bridge/linux_client.py")).group(1),
        "chrome": json.loads(read("chrome-extension/manifest.json"))["version"],
        "android": re.search(r'versionName\s*=\s*"([^"]+)"', read("android/app/build.gradle.kts")).group(1),
    }


def package_files():
    out = []
    for path in sorted((ROOT / "tapik_bridge").rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts and path.suffix in (".py", ".json"):
            out.append(path.relative_to(ROOT).as_posix())
    return out


COMMON = ["LICENSE", "README.md", "CHANGELOG.md", "THIRD_PARTY.md"]
ASSETS = ["assets/tapik.ico", "assets/tapik.png", "assets/bridge.ico", "assets/bridge.png"]
SERVER = COMMON + ASSETS + [
    "bridge_server.bat", "bridge_server.example.json", "setup_windows.ps1", "deploy/tapik-bridge.service",
    "chrome-extension/README.md", "docs/bridge-server.md", "docs/automatic-windows-certificates.md",
    "docs/google-drive.md", "docs/engine.md", "docs/validation-1.0.0.md",
]
WINDOWS = COMMON + ASSETS + [
    "vpn_client.py", "run.bat", "requirements.txt", "settings.example.json", "profiles.example.json",
    "tor_snowflake_tun.sample.json", "bridge_server.bat", "bridge_server.example.json", "bin/README.md",
    "setup_windows.ps1", "docs/windows-client.md", "docs/bridge-server.md", "docs/validation-1.0.0.md",
]
LINUX = COMMON + [
    "install_linux.sh", "tapik_linux.py", "deploy/tapik-linux.service", "docs/linux-guide.md",
    "docs/linux-client.md", "docs/validation-1.0.0.md",
]
# Include the current development-preview limitations with each Python package.
PREVIEW_DOCS = ["docs/DEVELOPMENT-REV00.md", "docs/SMART_DNS.md",
                "docs/emergency-pool.md", "docs/site-check.md",
                "docs/tsls-signed-update-pilot.md"]
SERVER += ["requirements.txt", "docs/DISTRIBUTION_ATTRIBUTION.md"] + PREVIEW_DOCS
WINDOWS += ["docs/DISTRIBUTION_ATTRIBUTION.md"] + PREVIEW_DOCS
LINUX += ["requirements.txt", "docs/DISTRIBUTION_ATTRIBUTION.md"] + PREVIEW_DOCS
# Desktop source archive must include the actual GUI entrypoints and the
# operator guides used to set up and verify newly supported options.
# Keep these with the normal release builder, not only a manual preview.
DESKTOP_GUIDES = ["docs/feature-acceptance-jan02.md", "docs/bridge-connection-options.md", "docs/domain-list-intake.md",
                  "docs/local-runtime-app-proxy.md", "docs/patterniha-community-intake.md",
                  "docs/patterniha-interop-review.md", "docs/patterniha-portfolio-audit.md",
                  "docs/release-integrity-checklist-2027-01-02.md"]
EGRESS_GUIDES = ["docs/bridge-quick-start.md", "docs/egress-policy.md",
                 "docs/local-status-dashboard.md", "docs/openvpn-egress-sidecar.md",
                 "docs/openvpn-profile-intake.md", "docs/subscription-intake.md"]
SERVER += DESKTOP_GUIDES + EGRESS_GUIDES + ["bin/README.md", "docs/BRIDGE-ACCOUNT-REVIEW-20270102.md",
                                          "docs/direct-smartdns-proxy.md"]
WINDOWS += DESKTOP_GUIDES + EGRESS_GUIDES + ["docs/windows-bridge-account.md",
                                           "docs/windows-local-runtime.md", "docs/windows-service-routing.md"]
LINUX += DESKTOP_GUIDES + ["tapik_linux_gui.py", "deploy/tapik-linux-gui.desktop", "docs/linux-gui.md"]
NOTICES = ("LICENSE", "THIRD_PARTY.md")
ANDROID_NOTICE_DIRECTORY = "android/app/src/main/assets/notices"
CHROME = ["manifest.json", "account-inspection.mjs", "companion-contract.mjs", "service-policy.mjs", "background.mjs", "controller.mjs", "policy.mjs", "groups.mjs", "network-gate.mjs",
          "diagnose.mjs", "ir-routing.mjs", "webrtc-guard.js", "popup.html", "popup.mjs", "options.html",
          "options.mjs", "ui.css", "icons/tapik.png", "README.md", *NOTICES, "DISTRIBUTION_ATTRIBUTION.md"]


def verify_attribution_sources():
    """Never silently diverge from the original root copyright/permission text."""
    for name in NOTICES:
        root = ROOT / name
        for copy in (ROOT/"chrome-extension"/name, ROOT/ANDROID_NOTICE_DIRECTORY/name):
            if copy.is_symlink() or not copy.is_file() or copy.read_bytes() != root.read_bytes():
                raise SystemExit(f"missing or divergent attribution notice: {copy.relative_to(ROOT)}")


def verify_android_attribution(apk):
    """Check newly supplied APK's exact embedded notices (not an APK signature check)."""
    try:
        with zipfile.ZipFile(apk) as archive:
            names=archive.namelist()
            if names.count("AndroidManifest.xml") != 1:
                raise SystemExit("APK missing unique AndroidManifest.xml")
            for name in NOTICES:
                path="assets/notices/"+name
                if names.count(path) != 1 or archive.read(path) != (ROOT/name).read_bytes():
                    raise SystemExit(f"APK missing or divergent attribution notice: {path}")
    except (OSError,zipfile.BadZipFile) as exc:
        raise SystemExit("invalid Android archive for attribution verification") from exc


def write_zip(target, members):
    """members: list of (archive name, source path)."""
    members = list(members)
    names = [name for name, _ in members]
    if len(names) != len(set(names)):
        raise SystemExit("duplicate archive member")
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name, source in members:
            info = zipfile.ZipInfo(name, STAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o755 if name.endswith((".sh", "tapik_linux.py", "tapik_linux_gui.py")) else 0o644) << 16
            z.writestr(info, source.read_bytes())


def members(files, prefix="", base=ROOT):
    missing = [f for f in files if not (base / f).is_file()]
    if missing:
        raise SystemExit(f"missing release files: {missing}")
    return [(prefix + f, base / f) for f in files]


def entry(path, version):
    data = path.read_bytes()
    return {"name": path.name, "version": version, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


def version_key(value):
    return tuple(int(p) for p in value.split("."))


def _read_sums(path):
    sums = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9_.-]+)", line)
        if not match or match[2] in sums:
            raise SystemExit("invalid or duplicate existing checksum entry")
        sums[match[2]] = match[1]
    return sums


def _stage_bytes(path, data):
    fd, name = tempfile.mkstemp(prefix=".android-release-", dir=path.parent)
    stage = Path(name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        stage.chmod(0o644)
        return stage
    except BaseException:
        stage.unlink(missing_ok=True)
        raise


def android_only(apk_source, v, notes=None):
    """Publish a new APK without rebuilding or replacing any existing platform ZIP.

    The normal Android workflow must verify the APK signature separately with
    apksigner before invoking this mode. Prevalidate all prior published
    files before creating any staged output.
    """
    latest_path = DOWNLOADS / "latest.json"
    sums_path = DOWNLOADS / "SHA256SUMS.txt"
    old = json.loads(latest_path.read_text(encoding="utf-8"))
    files = old["files"]
    if set(files) != {"android", "windows", "server", "linux"}:
        raise SystemExit("unexpected existing release platform entries")
    sums = _read_sums(sums_path)
    prefixes = {"android": ("TapikVPN-android", "apk"), "windows": ("TapikVPN-windows", "zip"),
                "server": ("TapikBridge-server", "zip"), "linux": ("TapikVPN-linux", "zip")}
    preserved = {}
    for platform, metadata in files.items():
        prefix, suffix = prefixes[platform]
        old_version = metadata["version"]
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", old_version):
            raise SystemExit(f"invalid existing {platform} version")
        if platform != "android" and old_version != v[platform]:
            raise SystemExit(f"cannot publish Android-only while {platform} source version changed")
        name = f"{prefix}-{old_version}.{suffix}"
        path = DOWNLOADS / name
        if metadata["name"] != name or path.is_symlink() or not path.is_file():
            raise SystemExit(f"invalid or missing existing artifact: {name}")
        actual = entry(path, old_version)
        if actual != metadata or sums.get(name) != actual["sha256"]:
            raise SystemExit(f"existing artifact size/hash mismatch: {name}")
        preserved[name] = (actual["sha256"], actual["size"])
    chrome = DOWNLOADS / f"TapikVPN-chrome-{v['chrome']}.zip"
    if chrome.is_symlink() or not chrome.is_file():
        raise SystemExit("missing current Chrome package")
    chrome_entry = entry(chrome, v["chrome"])
    # Chrome is intentionally absent from latest.json; SHA256SUMS is its
    # published integrity record. Capture actual size for preservation check.
    if sums.get(chrome.name) != chrome_entry["sha256"]:
        raise SystemExit("existing Chrome checksum mismatch")
    preserved[chrome.name] = (chrome_entry["sha256"], chrome_entry["size"])
    if set(sums) != set(preserved):
        raise SystemExit("unexpected existing checksum entries")
    if old["version"] != max((e["version"] for e in files.values()), key=version_key):
        raise SystemExit("inconsistent previous release version")

    apk_source = Path(apk_source)
    if not apk_source.is_file() or apk_source.stat().st_size == 0 or not zipfile.is_zipfile(apk_source):
        raise SystemExit("Android-only requires a nonempty APK archive")
    verify_attribution_sources()
    verify_android_attribution(apk_source)
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", v["android"]):
        raise SystemExit("invalid Android source version")
    if version_key(v["android"]) < version_key(files["android"]["version"]):
        raise SystemExit("Android-only refuses a version downgrade")
    target = DOWNLOADS / f"TapikVPN-android-{v['android']}.apk"
    apk_bytes = apk_source.read_bytes()
    new_entry = {"name": target.name, "version": v["android"],
                 "sha256": hashlib.sha256(apk_bytes).hexdigest(), "size": len(apk_bytes)}
    replacing = not target.exists()
    if target.is_symlink() or (not replacing and entry(target, v["android"]) != new_entry):
        raise SystemExit("refusing to rewrite an existing Android version with different bytes")
    new_files = dict(files)
    new_files["android"] = new_entry
    latest = {"version": max((e["version"] for e in new_files.values()), key=version_key),
              "notes": notes if notes is not None else old.get("notes", ""), "files": new_files}
    new_sums = [(e["sha256"], e["name"]) for e in new_files.values()]
    new_sums.append((chrome_entry["sha256"], chrome.name))
    latest_bytes = (json.dumps(latest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    sums_bytes = "".join(f"{digest}  {name}\n" for digest, name in new_sums).encode("utf-8")

    staged = {}
    try:
        if replacing:
            staged[target] = _stage_bytes(target, apk_bytes)
        staged[latest_path] = _stage_bytes(latest_path, latest_bytes)
        staged[sums_path] = _stage_bytes(sums_path, sums_bytes)
        # This operation never stages any existing platform archive. Recheck
        # unchanged published files immediately before promoting staged outputs.
        for name, (digest, size) in preserved.items():
            data = (DOWNLOADS / name).read_bytes()
            if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
                raise SystemExit(f"previous artifact changed during Android publication: {name}")
        # Never replace an APK with a path created concurrently, even if a
        # conflicting writer appears after the prevalidation. Hard-linking the
        # completed staged file is exclusive and avoids publishing partial bytes.
        if replacing:
            try:
                os.link(staged[target], target)
            except FileExistsError as exc:
                raise SystemExit("Android target appeared during publication; retry verification") from exc
        for path in (latest_path, sums_path):
            os.replace(staged[path], path)
    finally:
        for stage in staged.values():
            stage.unlink(missing_ok=True)
    print(f"{target.name}  {new_entry['size']} bytes  {new_entry['sha256']}")
    print("Android-only release: all previously published APK/ZIP artifacts preserved.")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--notes", help="release notes for latest.json (default: keep the current notes)")
    ap.add_argument("--apk", help="signed APK built by the android workflow (default: keep the listed one)")
    ap.add_argument("--android-only", action="store_true", help="publish APK without rebuilding other platforms")
    args = ap.parse_args(argv)
    if args.android_only and not args.apk:
        ap.error("--android-only requires --apk")
    v = versions()
    if args.android_only:
        return android_only(args.apk, v, args.notes)
    verify_attribution_sources()
    if args.apk:
        verify_android_attribution(Path(args.apk))
    pkg = package_files()
    built = {"server":DOWNLOADS / f"TapikBridge-server-{v['server']}.zip",
             "windows":DOWNLOADS / f"TapikVPN-windows-{v['windows']}.zip",
             "linux":DOWNLOADS / f"TapikVPN-linux-{v['linux']}.zip"}
    chrome = DOWNLOADS / f"TapikVPN-chrome-{v['chrome']}.zip"
    latest_path = DOWNLOADS / "latest.json"
    old = json.loads(latest_path.read_text(encoding="utf-8"))
    files = {}
    with tempfile.TemporaryDirectory(prefix=".release-stage-", dir=DOWNLOADS) as directory:
        stage = Path(directory)
        candidates = {p:stage/p.name for p in (*built.values(),chrome)}
        write_zip(candidates[built["server"]], members(SERVER + pkg, "TapikBridge/"))
        write_zip(candidates[built["windows"]], members(WINDOWS + pkg))
        write_zip(candidates[built["linux"]], members(LINUX + pkg, "TapikVPN-linux/"))
        write_zip(candidates[chrome], members(CHROME, base=ROOT / "chrome-extension"))
        if args.apk:
            apk = DOWNLOADS / f"TapikVPN-android-{v['android']}.apk"
            candidates[apk] = stage/apk.name
            shutil.copyfile(args.apk,candidates[apk])
        # Never replace same-version historical artifacts. Build everything
        # before promoting any file, preserving existing source and checksums.
        def check_existing(target, source):
            if target.is_symlink() or (target.exists() and
                    (not target.is_file() or target.read_bytes()!=source.read_bytes())):
                raise SystemExit(f"refusing to overwrite existing version: {target.name}; increment the version")
        for target,source in candidates.items():
            check_existing(target,source)
        for target,source in candidates.items():
            if not target.exists():
                try:
                    os.link(source,target)
                except FileExistsError:
                    check_existing(target,source)
        if args.apk:
            files["android"] = entry(apk, v["android"])
        else:
            files["android"] = old["files"]["android"]
    for kind in ("windows", "server", "linux"):
        files[kind] = entry(built[kind], v[kind])

    def key(s):
        return tuple(int(p) for p in s.split("."))
    latest = {"version": max((e["version"] for e in files.values()), key=key), "notes": args.notes or old.get("notes", ""), "files": files}
    latest_path.write_text(json.dumps(latest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    sums = [(e["sha256"], e["name"]) for e in files.values()]
    sums.append((hashlib.sha256(chrome.read_bytes()).hexdigest(), chrome.name))
    (DOWNLOADS / "SHA256SUMS.txt").write_text("".join(f"{d}  {n}\n" for d, n in sums), encoding="utf-8")
    for e in files.values():
        print(f"{e['name']}  {e['size']} bytes  {e['sha256']}")
    print(f"{chrome.name}  {chrome.stat().st_size} bytes")


if __name__ == "__main__":
    sys.exit(main())
