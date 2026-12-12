"""External programs the bridge can use: sing-box (WireGuard, upstream VPN links) and Tor.

sing-box is downloaded from the official GitHub release on first use (SHA-256 checked);
Tor comes from the system (Linux: apt install tor) or bin\\tor.exe (Windows setup).
"""

import hashlib
import io
import logging
import os
import platform
import shutil
import sys
import tarfile
import urllib.request
import zipfile

log = logging.getLogger("tapik-bridge")

SINGBOX_VERSION = "1.12.25"
SINGBOX_SHA256 = {
    "linux-amd64": "a1ec76e2b6b139eb747a1b1ebee7d14b8d4be5a833596cad8070a31ef960301f",
    "linux-arm64": "719b76196c8b31efa636b2d8f669e314547e0da0a5ab38a75e1882d307bbd154",
    "windows-amd64": "492df6eb97c4c749d45350d792ecece71278d83c4979149ba6a142765b8fc1d4",
    "windows-arm64": "5c722c7e3ff23fbb0f09a49dce10726b3e4f39e4bc4bf17d2826fbb6b990ef7a",
    "windows-386": "ae6972f9c9d4d4f718ee714d594748daff030c69d65a1c27ef29bcca150ce427",
}
EXE = ".exe" if sys.platform == "win32" else ""


def _platform_key():
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64",
            "i386": "386", "i686": "386", "x86": "386"}.get(machine, machine)
    system = "windows" if sys.platform == "win32" else "linux"
    return f"{system}-{arch}"


def _candidates(app_dir, name, extra=()):
    yield from extra
    for base in (app_dir, os.path.join(app_dir, "bridge_data")):
        yield os.path.join(base, "bin", name + EXE)
        yield os.path.join(base, "bin", "Tor", name + EXE)
    found = shutil.which(name)
    if found:
        yield found
    if sys.platform != "win32":
        yield f"/usr/bin/{name}"
        yield f"/usr/sbin/{name}"
        yield f"/usr/local/bin/{name}"


def find_binary(app_dir, name, configured=""):
    for path in _candidates(app_dir, name, [configured] if configured else []):
        if path and os.path.isfile(path):
            return path
    return None


def ensure_singbox(app_dir, configured=""):
    """Path of a usable sing-box; downloads the pinned release when none is found. None on failure."""
    path = find_binary(app_dir, "sing-box", configured)
    if path:
        return path
    key = _platform_key()
    expected = SINGBOX_SHA256.get(key)
    if not expected:
        log.error("sing-box: no download for %s; install sing-box %s and put it in bin/", key, SINGBOX_VERSION)
        return None
    name = f"sing-box-{SINGBOX_VERSION}-{key}"
    url = (f"https://github.com/SagerNet/sing-box/releases/download/v{SINGBOX_VERSION}/"
           f"{name}.{'zip' if key.startswith('windows') else 'tar.gz'}")
    log.info("Downloading sing-box %s (%s) ...", SINGBOX_VERSION, key)
    try:
        with urllib.request.urlopen(url, timeout=120) as response:
            data = response.read()
    except OSError as error:
        log.error("sing-box download failed: %s; put sing-box%s in %s", error, EXE, os.path.join(app_dir, "bin"))
        return None
    if hashlib.sha256(data).hexdigest() != expected:
        log.error("sing-box download has a wrong SHA-256; not used")
        return None
    target_dir = os.path.join(app_dir, "bin")
    os.makedirs(target_dir, exist_ok=True)
    target = os.path.join(target_dir, "sing-box" + EXE)
    member = f"{name}/sing-box{EXE}"
    if key.startswith("windows"):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            content = z.read(member)
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
            content = t.extractfile(member).read()
    with open(target + ".part", "wb") as f:
        f.write(content)
    os.replace(target + ".part", target)
    if sys.platform != "win32":
        os.chmod(target, 0o755)
    log.info("sing-box installed: %s", target)
    return target


def find_tor(app_dir, configured=""):
    extra = [configured] if configured else []
    if sys.platform == "win32":
        extra += [os.path.join(app_dir, "bin", "tor.exe"),
                  r"C:\Program Files\Tor Browser\Browser\TorBrowser\Tor\tor.exe"]
    for path in _candidates(app_dir, "tor", extra):
        if path and os.path.isfile(path):
            return path
    return None


def find_lyrebird(tor_path):
    if not tor_path:
        return None
    base = os.path.dirname(tor_path)
    for name in ("lyrebird" + EXE, os.path.join("pluggable_transports", "lyrebird" + EXE)):
        path = os.path.join(base, name)
        if os.path.isfile(path):
            return path
    return shutil.which("lyrebird") or shutil.which("obfs4proxy")
