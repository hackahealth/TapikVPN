"""New versions published in the GitHub repository (downloads/latest.json).

latest.json:
    {"version": "0.5.0", "notes": "...",
     "files": {"android": {"name": "...apk", "sha256": "...", "size": 123},
               "windows": {...}, "server": {...}}}
"""

import hashlib
import json
import os
import time
import urllib.request

from .protocol import parse_version

REPO = "hackahealth/TapikVPN"
BRANCH = "main"
MIRRORS = (
    f"https://raw.githubusercontent.com/{REPO}/{BRANCH}/downloads/",
    f"https://github.com/{REPO}/raw/{BRANCH}/downloads/",
    f"https://cdn.jsdelivr.net/gh/{REPO}@{BRANCH}/downloads/",
)
USER_AGENT = "TapikVPN-updater"
# Optional extra mirror tried first (for example a copy of downloads/ on your own web server when GitHub is
# filtered): environment variable TAPIK_UPDATE_URL=https://example.com/tapik/downloads/
_EXTRA = os.environ.get("TAPIK_UPDATE_URL", "").strip()
if _EXTRA:
    MIRRORS = (_EXTRA.rstrip("/") + "/",) + MIRRORS


class UpdateError(Exception):
    pass


def _open(url, timeout):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Cache-Control": "no-cache"})
    return urllib.request.urlopen(request, timeout=timeout)


def fetch_latest(timeout=15):
    """The release manifest, or raises UpdateError."""
    errors = []
    for base in MIRRORS:
        try:
            with _open(base + f"latest.json?t={int(time.time())}", timeout) as response:
                data = json.loads(response.read(256 * 1024).decode("utf-8"))
            if isinstance(data, dict) and data.get("version") and isinstance(data.get("files"), dict):
                data["_base"] = base
                return data
        except Exception as error:  # network errors, filtering, bad JSON: try the next mirror
            errors.append(f"{base.split('/')[2]}: {error}")
    raise UpdateError("GitHub is not reachable (" + "; ".join(errors) + ")")


def newer(manifest, current, platform):
    """File entry of `platform` when the manifest has a newer version than `current`, else None."""
    entry = (manifest.get("files") or {}).get(platform)
    if not entry or parse_version(entry.get("version") or manifest["version"]) <= parse_version(current):
        return None
    return entry


def download(manifest, entry, dest_dir, progress=None, timeout=30):
    """Download one file of the manifest into dest_dir and check its SHA-256. Returns the path."""
    name = os.path.basename(entry["name"])
    os.makedirs(dest_dir, exist_ok=True)
    path = os.path.join(dest_dir, name)
    bases = [manifest.get("_base")] + [m for m in MIRRORS if m != manifest.get("_base")]
    last = None
    for base in bases:
        if not base:
            continue
        digest = hashlib.sha256()
        done = 0
        try:
            with _open(base + name, timeout) as response, open(path + ".part", "wb") as f:
                total = int(response.headers.get("Content-Length") or entry.get("size") or 0)
                while True:
                    chunk = response.read(256 * 1024)
                    if not chunk:
                        break
                    f.write(chunk)
                    digest.update(chunk)
                    done += len(chunk)
                    if progress:
                        progress(done, total)
        except Exception as error:
            last = error
            continue
        if digest.hexdigest().lower() != str(entry.get("sha256", "")).lower():
            last = UpdateError(f"{name}: SHA-256 does not match (download damaged or changed)")
            continue
        os.replace(path + ".part", path)
        return path
    try:
        os.remove(path + ".part")
    except OSError:
        pass
    raise UpdateError(f"download of {name} failed: {last}")
