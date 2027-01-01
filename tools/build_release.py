#!/usr/bin/env python3
"""Builds the release files in downloads/ and writes latest.json and SHA256SUMS.txt.

    python tools/build_release.py [--notes "..."] [--apk path/to/signed.apk]

Versions come from the sources (tapik_bridge.__version__, vpn_client.CLIENT_VERSION, linux_client.CLIENT_VERSION,
chrome-extension/manifest.json, android versionName). Zips are reproducible: sorted members, fixed timestamps.
"""
import argparse
import hashlib
import json
import re
import shutil
import sys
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
SERVER += ["requirements.txt"] + PREVIEW_DOCS
WINDOWS += PREVIEW_DOCS
LINUX += ["requirements.txt"] + PREVIEW_DOCS
CHROME = ["manifest.json", "background.mjs", "controller.mjs", "policy.mjs", "groups.mjs", "network-gate.mjs",
          "diagnose.mjs", "ir-routing.mjs", "webrtc-guard.js", "popup.html", "popup.mjs", "options.html",
          "options.mjs", "ui.css", "icons/tapik.png", "README.md"]


def write_zip(target, members):
    """members: list of (archive name, source path)."""
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name, source in members:
            info = zipfile.ZipInfo(name, STAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o755 if name.endswith((".sh", "tapik_linux.py")) else 0o644) << 16
            z.writestr(info, source.read_bytes())


def members(files, prefix="", base=ROOT):
    missing = [f for f in files if not (base / f).is_file()]
    if missing:
        raise SystemExit(f"missing release files: {missing}")
    return [(prefix + f, base / f) for f in files]


def entry(path, version):
    data = path.read_bytes()
    return {"name": path.name, "version": version, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--notes", help="release notes for latest.json (default: keep the current notes)")
    ap.add_argument("--apk", help="signed APK built by the android workflow (default: keep the listed one)")
    args = ap.parse_args(argv)
    v = versions()
    pkg = package_files()
    built = {}
    built["server"] = DOWNLOADS / f"TapikBridge-server-{v['server']}.zip"
    write_zip(built["server"], members(SERVER + pkg, "TapikBridge/"))
    built["windows"] = DOWNLOADS / f"TapikVPN-windows-{v['windows']}.zip"
    write_zip(built["windows"], members(WINDOWS + pkg))
    built["linux"] = DOWNLOADS / f"TapikVPN-linux-{v['linux']}.zip"
    write_zip(built["linux"], members(LINUX + pkg, "TapikVPN-linux/"))
    chrome = DOWNLOADS / f"TapikVPN-chrome-{v['chrome']}.zip"
    write_zip(chrome, members(CHROME, base=ROOT / "chrome-extension"))

    latest_path = DOWNLOADS / "latest.json"
    old = json.loads(latest_path.read_text(encoding="utf-8"))
    files = {}
    if args.apk:
        apk = DOWNLOADS / f"TapikVPN-android-{v['android']}.apk"
        if Path(args.apk).resolve() != apk.resolve():
            shutil.copyfile(args.apk, apk)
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
