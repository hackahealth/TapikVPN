"""The bridge server updates itself from the GitHub repository (downloads/latest.json, "server" entry).

Install: download the server zip (SHA-256 from latest.json), unpack it into a staging folder, check that every
Python file compiles and that the new server imports and reports the expected version, back up the files that
are replaced, then copy the new files over the installation. Configuration, users, certificates, keys and the
data folder are never touched.

Restart: Linux/macOS replace the running process (same PID, so systemd and the panel keep tracking it).
Windows: a supervised server (started by the panel or bridge_server.bat) exits with EXIT_RESTART and its
supervisor starts it again; otherwise this process starts the new server as its child and waits for it.

Rollback: if the new version fails to start three times in a row, the backup is restored and that version is
skipped by automatic updates.
"""

import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile

from . import __version__, github_update
from .protocol import parse_version
from .update_paths import archive_path

log = logging.getLogger("tapik_bridge.selfupdate")

INSTALL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXIT_RESTART = 75
STATE_FILE = "self_update.json"
BACKUP_DIR = "backup"
CHECK_HOURS = 6
HEALTHY_AFTER = 120          # seconds a new version must run before it counts as good
MAX_FAILED_STARTS = 3
ZIP_ROOT = "TapikBridge/"
# never replaced, whatever the zip contains
PROTECTED_NAMES = {"bridge_server.json", ".tapik_python", "setup.log", "profiles.json", "settings.json",
                   "network_recovery.json", "proxy_recovery.json", "antileak_recovery.json"}
PROTECTED_DIRS = ("bridge_data/", "bin/", "updates/", "backup/", ".git/")
ALLOWED_EXT = (".py", ".bat", ".ps1", ".txt", ".md", ".json", ".ico", ".png", ".service", ".sh")


class SelfUpdateError(Exception):
    pass


# ------------------------------------------------------------------ state
def _state_path(data_dir):
    return os.path.join(data_dir, STATE_FILE)


def load_state(data_dir):
    try:
        with open(_state_path(data_dir), "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(data_dir, state):
    os.makedirs(data_dir, exist_ok=True)
    tmp = _state_path(data_dir) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)
    os.replace(tmp, _state_path(data_dir))


def data_dir_for(config_path):
    base = os.path.dirname(os.path.abspath(config_path))
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            name = json.load(f).get("data_dir", "bridge_data")
    except (OSError, ValueError, AttributeError):
        name = "bridge_data"
    return os.path.join(base, name)


# ------------------------------------------------------------------ check
def check(timeout=15):
    """(manifest, entry): entry is the server file when GitHub has a newer server than this one, else None."""
    manifest = github_update.fetch_latest(timeout)
    return manifest, github_update.newer(manifest, __version__, "server")


def entry_version(manifest, entry):
    return str(entry.get("version") or manifest.get("version"))


# ------------------------------------------------------------------ install
def _members(zip_file):
    """(zip member, relative path) of every file the update may write."""
    out = []
    for info in zip_file.infolist():
        name = archive_path(info.filename, PROTECTED_NAMES, PROTECTED_DIRS, ZIP_ROOT)
        if info.is_dir() or name is None or name.lower().endswith((".pem", ".key", ".jks")):
            continue
        if not (name.endswith(ALLOWED_EXT) or name == "LICENSE"):
            continue
        out.append((info, name))
    return out


def _smoke_test(staging, expected):
    """The new server must import and report the expected version, using the same Python."""
    code = ("import sys; sys.path.insert(0, sys.argv[1]); import tapik_bridge, tapik_bridge.server, "
            "tapik_bridge.admin; print(tapik_bridge.__version__)")
    try:
        result = subprocess.run([sys.executable, "-c", code, staging], cwd=staging, capture_output=True,
                                text=True, timeout=60,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError) as error:
        raise SelfUpdateError(f"could not test the new version: {error}")
    if result.returncode != 0:
        tail = (result.stderr or result.stdout).strip().splitlines()[-1:] or ["unknown error"]
        raise SelfUpdateError(f"the new version does not start here: {tail[0]}")
    got = result.stdout.strip().splitlines()[-1:] or [""]
    if parse_version(got[0]) != parse_version(expected):
        raise SelfUpdateError(f"the downloaded server reports version {got[0]!r}, expected {expected}")


def install(manifest, entry, data_dir, install_dir=INSTALL_DIR, progress=None):
    """Download, verify and install the server zip of the manifest. Returns the new version."""
    if github_update._verified_manifest(manifest):
        if github_update.newer(manifest, __version__, "server") != entry:
            raise SelfUpdateError("signed server artifact is not a newer trusted server version")
    version = entry_version(manifest, entry)
    install_dir = os.path.abspath(install_dir)
    if not os.path.isfile(os.path.join(install_dir, "tapik_bridge", "server.py")):
        raise SelfUpdateError(f"{install_dir} is not a bridge installation")
    if not os.access(os.path.join(install_dir, "tapik_bridge"), os.W_OK):
        raise SelfUpdateError(f"no permission to write {install_dir} (run the bridge as the owner of its folder)")
    lock = os.path.join(data_dir, "self_update.lock")
    os.makedirs(data_dir, exist_ok=True)
    try:
        if os.path.exists(lock) and time.time() - os.path.getmtime(lock) > 900:
            os.remove(lock)                                   # left behind by a crash
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.close(fd)
    except FileExistsError:
        raise SelfUpdateError("another update is already running")
    try:
        with tempfile.TemporaryDirectory(prefix="tapik-update-") as tmp:
            path = github_update.download(manifest, entry, tmp, progress)
            staging = os.path.join(tmp, "new")
            with zipfile.ZipFile(path) as z:
                members = _members(z)
                if not any(name == "tapik_bridge/server.py" for _, name in members):
                    raise SelfUpdateError("the downloaded file is not a bridge server package")
                for info, name in members:
                    target = os.path.join(staging, *name.split("/"))
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    with z.open(info) as src, open(target, "wb") as dst:
                        shutil.copyfileobj(src, dst)
            for _, name in members:
                if name.endswith(".py"):
                    with open(os.path.join(staging, *name.split("/")), "rb") as f:
                        try:
                            compile(f.read(), name, "exec")
                        except SyntaxError as error:
                            raise SelfUpdateError(f"{name} does not compile: {error}")
            _smoke_test(staging, version)
            # Recheck durable floor after staging/smoke, before replacing any program files.
            github_update._verified_manifest(manifest)
            backup = os.path.join(data_dir, BACKUP_DIR, __version__)
            if os.path.isdir(backup):
                shutil.rmtree(backup, ignore_errors=True)
            os.makedirs(backup, exist_ok=True)
            done = []
            try:
                for _, name in members:
                    target = os.path.join(install_dir, *name.split("/"))
                    if os.path.isfile(target):
                        keep = os.path.join(backup, *name.split("/"))
                        os.makedirs(os.path.dirname(keep), exist_ok=True)
                        shutil.copy2(target, keep)
                for _, name in members:
                    target = os.path.join(install_dir, *name.split("/"))
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    shutil.copyfile(os.path.join(staging, *name.split("/")), target + ".new")
                    os.replace(target + ".new", target)
                    done.append(name)
            except OSError as error:
                restore(backup, install_dir, done)
                raise SelfUpdateError(f"could not replace the files ({error}); the previous version was kept")
            _drop_bytecode(install_dir)
    finally:
        try:
            os.remove(lock)
        except OSError:
            pass
    state = load_state(data_dir)
    state.update({"pending": {"from": __version__, "to": version, "backup": backup,
                              "files": [n for _, n in members], "starts": 0, "time": time.time()},
                  "last_install": {"version": version, "time": time.time()}})
    save_state(data_dir, state)
    log.info("Installed bridge server %s (was %s); backup of the previous files: %s", version, __version__, backup)
    return version


def _drop_bytecode(install_dir):
    cache = os.path.join(install_dir, "tapik_bridge", "__pycache__")
    shutil.rmtree(cache, ignore_errors=True)


def restore(backup, install_dir=INSTALL_DIR, names=None):
    """Put the backed-up files back (names: only those; files that did not exist before are removed)."""
    if names is None:
        names = []
        for root, _, files in os.walk(backup):
            names += [os.path.relpath(os.path.join(root, f), backup).replace(os.sep, "/") for f in files]
    for name in names:
        source = os.path.join(backup, *name.split("/"))
        target = os.path.join(install_dir, *name.split("/"))
        try:
            if os.path.isfile(source):
                shutil.copyfile(source, target + ".new")
                os.replace(target + ".new", target)
            elif os.path.isfile(target):
                os.remove(target)
        except OSError as error:
            log.error("Restore of %s failed: %s", name, error)
    _drop_bytecode(install_dir)


# ------------------------------------------------------------------ start / health
def startup_guard(data_dir, install_dir=INSTALL_DIR):
    """Called when the server starts. Counts starts of a freshly installed version and rolls back after
    MAX_FAILED_STARTS failed ones. Returns True when it rolled back (the caller should restart)."""
    state = load_state(data_dir)
    pending = state.get("pending")
    if not pending:
        return False
    if parse_version(__version__) != parse_version(pending.get("to", "0")):
        state.pop("pending", None)        # replaced by hand meanwhile
        save_state(data_dir, state)
        return False
    pending["starts"] = int(pending.get("starts", 0)) + 1
    if pending["starts"] > MAX_FAILED_STARTS:
        log.error("Bridge %s failed to start %d times: going back to %s", pending["to"], MAX_FAILED_STARTS,
                  pending.get("from"))
        files = pending.get("files") or None
        restore(pending["backup"], install_dir, files)
        state.setdefault("bad", [])
        if pending["to"] not in state["bad"]:
            state["bad"].append(pending["to"])
        state.pop("pending", None)
        state["rolled_back"] = {"version": pending["to"], "to": pending.get("from"), "time": time.time()}
        save_state(data_dir, state)
        return True
    save_state(data_dir, state)
    log.info("Running freshly installed bridge %s (start %d)", __version__, pending["starts"])
    return False


def mark_healthy(data_dir):
    state = load_state(data_dir)
    if state.pop("pending", None) is not None:
        save_state(data_dir, state)
        log.info("Bridge %s is running fine; update complete.", __version__)


def skipped(data_dir, version):
    return version in (load_state(data_dir).get("bad") or [])


def restart_command(argv):
    return [sys.executable, "-m", "tapik_bridge.server"] + list(argv)


def restart(argv, supervised):
    """Start the (new) server in place of this process. Returns the exit code for this process on Windows."""
    command = restart_command(argv)
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join([INSTALL_DIR] + [p for p in env.get("PYTHONPATH", "").split(os.pathsep) if p])
    logging.shutdown()
    if os.name != "nt":
        os.execve(sys.executable, command, env)
    if supervised:
        return EXIT_RESTART
    # Windows without a supervisor (startup task, plain console): run the new server as a child and stay as its
    # thin parent, so whatever started this process still tracks (and can stop) the bridge.
    try:
        return subprocess.call(command, env=env)
    except KeyboardInterrupt:
        return 0
