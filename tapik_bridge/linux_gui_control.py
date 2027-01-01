"""Unprivileged Linux desktop GUI controller; no password capture or shell execution."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

from .linux_client import PROFILE_TEMPLATE, PROFILE_PATH, smart_dns_mode, named_route, discover_account, open_named_proxy, service_policy
from .protocol import BridgeError
from .linux_network import MODES
from .routing import SERVICE_GROUPS, normalize_service_entry

MAX_PROFILE_BYTES = 128 * 1024
SERVICE = "tapik-linux.service"
ROOT_PROFILE = "/etc/tapikvpn/profile.json"
USER_PROFILE = Path.home() / ".config" / "tapikvpn" / "profile.json"
_ENTRYPOINT = str(Path(__file__).resolve().parent.parent / "tapik_linux.py")
_DNS_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
_GUI_FIELDS = {"server", "port", "username", "password", "tls", "domain", "sni", "path",
               "mode", "services", "custom", "allow_lan", "block_quic", "direct_dns",
               "tls_fragment", "iran_direct", "smart_dns_mode", "egress_route", "service_routing", "service_udp"}


class GuiError(ValueError):
    pass


def service_policy_rows(catalog):
    """Only authenticated server-defined groups/routes are shown (including custom groups)."""
    if catalog is None:
        raise GuiError("Service route catalog unavailable")
    def choices(routes):
        return tuple(dict.fromkeys((*routes, "block")))
    return (("", "Default for other destinations", choices(catalog.default_routes)),
            *((g.id, g.label, choices(g.routes)) for g in catalog.groups))


def selected_service_policy(catalog, selections):
    from .client_service_routing import normalize_policy
    rows = service_policy_rows(catalog)
    expected = {key for key, _, _ in rows}
    if set(selections) != expected or any(selections[key] not in routes for key, _, routes in rows):
        raise GuiError("Choose an explicit allowed value for every group and the default.")
    try:
        return normalize_policy({"version":1, "groups":{g:v for g,v in selections.items() if g},
                                 "default":selections[""]}, catalog)
    except ValueError:
        raise GuiError("Selections not authorized by the current Bridge account.") from None


def _string(value, name, limit, *, optional=False):
    if not isinstance(value, str) or len(value.encode("utf-8")) > limit or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise GuiError(f"Invalid {name}")
    if not optional and not value.strip():
        raise GuiError(f"{name} is required")
    return value


def _host(value, name, optional=False):
    value = _string(value, name, 253, optional=optional).strip()
    if not value and optional:
        return ""
    try:
        return str(ipaddress.ip_address(value.strip("[]")))
    except ValueError:
        pass
    try:
        canonical = value.rstrip(".").encode("idna").decode("ascii")
    except UnicodeError:
        raise GuiError(f"Invalid {name}") from None
    if not canonical or not all(_DNS_LABEL.fullmatch(label) for label in canonical.split(".")):
        raise GuiError(f"Invalid {name}")
    return canonical.lower()


def validate_profile(profile):
    """Validate only known fields and retain other existing CLI-compatible fields."""
    if not isinstance(profile, dict):
        raise GuiError("Invalid JSON profile object")
    data = dict(PROFILE_TEMPLATE, **profile)
    data["server"] = _host(data["server"], "Bridge server")
    if type(data["port"]) is not int or not 1 <= data["port"] <= 65535:
        raise GuiError("Bridge port must be 1–65535")
    data["username"] = _string(data["username"], "Username", 255)
    data["password"] = _string(data["password"], "Password", 4096, optional=True)
    for field in ("domain", "sni"):
        data[field] = _host(data[field], field, optional=True)
    data["path"] = _string(data["path"], "WebSocket path", 1024, optional=True) or "/"
    if not data["path"].startswith("/") or data["path"].startswith("//"):
        raise GuiError("WebSocket path must begin with one slash")
    for key in ("tls", "allow_lan", "block_quic", "iran_direct", "service_udp"):
        if type(data[key]) is not bool:
            raise GuiError(f"Invalid boolean {key}")
    if data["mode"] not in MODES:
        raise GuiError("Choose services or full VPN mode")
    if not isinstance(data["services"], list) or any(not isinstance(v, str) or v not in SERVICE_GROUPS for v in data["services"]):
        raise GuiError("Invalid service selection")
    if not isinstance(data["custom"], list) or len(data["custom"]) > 128:
        raise GuiError("Invalid custom destination list")
    custom = []
    for item in data["custom"]:
        item = _string(item, "Custom destination", 253)
        normalized = normalize_service_entry(item)
        if not normalized:
            raise GuiError("Invalid custom destination")
        custom.append(normalized)
    data["custom"] = list(dict.fromkeys(custom))
    if data["direct_dns"] not in ("system", "doh"):
        raise GuiError("Direct DNS must be system or doh")
    from .tlsfragment import MODES as FRAGMENTS
    if data["tls_fragment"] not in ("", *FRAGMENTS):
        raise GuiError("Invalid TLS fragmentation mode")
    try:
        smart_dns_mode(data)
        named_route(data)
        data["service_routing"] = service_policy(data)
    except SystemExit as error:
        raise GuiError(str(error)) from None
    try:
        if len(json.dumps(data, ensure_ascii=False).encode("utf-8")) > MAX_PROFILE_BYTES:
            raise GuiError("Profile exceeds size limit")
    except (TypeError, ValueError):
        raise GuiError("Invalid or oversized profile data") from None
    return data


def _read_secure(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError:
        raise GuiError("Profile inaccessible or symlinked; use a private file owned by your account") from None
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise GuiError("Profile must be an ordinary 0600 file owned by the current account")
        raw = f.read(MAX_PROFILE_BYTES + 1)
        if len(raw) > MAX_PROFILE_BYTES:
            raise GuiError("Profile exceeds size limit")
        return raw


def read_profile(path):
    path = Path(path).expanduser()
    raw = _read_secure(path)
    if raw is None:
        return dict(PROFILE_TEMPLATE), None
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeError):
        raise GuiError("Invalid profile JSON; existing file left unchanged") from None
    if not isinstance(data, dict):
        raise GuiError("Invalid profile JSON object")
    return dict(PROFILE_TEMPLATE, **data), hashlib.sha256(raw).hexdigest()


def save_profile(path, original, edits, fingerprint):
    """Atomic 0600 save, with optimistic stale-file detection and no symlink target writes."""
    path = Path(path).expanduser()
    if not isinstance(original, dict) or not isinstance(edits, dict) or not set(edits) <= _GUI_FIELDS:
        raise GuiError("Invalid profile edit fields")
    data = validate_profile({**original, **edits})
    payload = (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    if len(payload) > MAX_PROFILE_BYTES:
        raise GuiError("Profile exceeds size limit")
    # Only the per-user default directory may be created by this GUI.
    if path.parent == USER_PROFILE.parent:
        try:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        except OSError:
            raise GuiError("Cannot create private profile directory") from None
    try:
        parent = path.parent.stat()
        if parent.st_uid != os.geteuid() or not stat.S_ISDIR(parent.st_mode) or parent.st_mode & 0o022:
            raise GuiError("Profile directory must be owned by your account and not group/world writable")
    except OSError:
        raise GuiError("Profile directory is not available; create a private directory first") from None

    def check_current():
        raw = _read_secure(path)
        current = hashlib.sha256(raw).hexdigest() if raw is not None else None
        if current != fingerprint:
            raise GuiError("Profile changed since loading; reload before saving")

    check_current()
    temp_path = None
    try:
        fd, temp_path = tempfile.mkstemp(prefix=".tapik-profile-", dir=path.parent)
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        check_current()
        if fingerprint is None:
            # Creation must not overwrite a concurrently created profile.
            os.link(temp_path, path)
            os.unlink(temp_path)
        else:
            os.replace(temp_path, path)
        temp_path = None
    except OSError:
        raise GuiError("Could not securely save profile; check file ownership/permissions") from None
    finally:
        if temp_path is not None:
            try:
                os.unlink(temp_path)
            except OSError:
                pass
    return data, hashlib.sha256(payload).hexdigest()


class Commands:
    """Fixed commands; no shell, sudo, pkexec, profile passwords or arbitrary program arguments."""
    def __init__(self, run=subprocess.run, *, systemctl=None):
        self.proxy = None
        from .linux_runtime_session import LinuxLocalRuntimeSession
        self.runtime_session=LinuxLocalRuntimeSession()
        self._run = run
        self._systemctl = systemctl or next((p for p in ("/usr/bin/systemctl", "/bin/systemctl") if os.path.isfile(p)), None)

    def _call(self, argv, timeout):
        try:
            return self._run(argv, capture_output=True, text=True, errors="replace", timeout=timeout, shell=False)
        except (OSError, subprocess.TimeoutExpired):
            raise GuiError("Command unavailable or timed out") from None

    def status(self):
        try:
            result = self._call([sys.executable, _ENTRYPOINT, "status"], 8)
            values = json.loads(result.stdout)
            if result.returncode not in (0, 3) or not isinstance(values, dict):
                raise ValueError
            connected = values.get("connected")
            locked = values.get("locked")
            return {"connected": connected if type(connected) is bool else None,
                    "locked": locked if type(locked) is bool else None,
                    "smart_dns_mode": values.get("smart_dns_mode") if values.get("smart_dns_mode") in ("inherit", "on", "off") else None}
        except (GuiError, ValueError, AttributeError):
            return {"connected": None, "locked": None, "smart_dns_mode": None}

    def _account_profile(self, path, expected):
        # Use exactly the saved private credentials; never put passwords in argv or UI diagnostics.
        profile, fingerprint = read_profile(path)
        if expected is None or fingerprint != expected:
            raise GuiError("Profile changed; reload before refreshing account")
        profile = validate_profile(profile)
        profile["password"] = os.environ.get("TAPIK_BRIDGE_PASSWORD") or profile["password"]
        if not profile["password"]:
            raise GuiError("Enter the Bridge password and save the profile first")
        return profile

    def start_proxy(self, path, expected):
        if self.proxy is not None:
            raise GuiError("A local app proxy is already active")
        profile = self._account_profile(path, expected)
        try:
            self.proxy = open_named_proxy(profile)
        except (OSError, ValueError, RuntimeError, BridgeError, SystemExit):
            raise GuiError("Proxy refused. Check TLS trust, grants, active service and port availability.") from None
        scope="TCP + named direct UDP" if getattr(self.proxy,"negotiated_service_udp",False) else "TCP only"
        return f"Local app SOCKS5 proxy: 127.0.0.1:{self.proxy.listen_port}. {scope}; no system routing."

    def stop_proxy(self):
        if self.proxy is None:
            return "No desktop app proxy is active."
        self.proxy.stop()
        self.proxy = None
        return "Desktop app proxy stopped; system service unchanged."

    def start_local_runtime(self,port,*,confirmed=False):
        from .local_runtime_proxy import RuntimeProxyError
        try:
            return self.runtime_session.start(port,confirmed=confirmed)
        except (RuntimeProxyError,OSError,RuntimeError):
            raise GuiError("Local SOCKS runtime unavailable, cancelled or invalid. No connection fallback.") from None

    def local_runtime_endpoint(self):
        return self.runtime_session.endpoint

    def stop_local_runtime(self):
        from .local_runtime_proxy import RuntimeProxyError
        try:
            self.runtime_session.stop()
        except RuntimeProxyError:
            raise GuiError("Local runtime proxy is still stopping; do not use the old listener.") from None
        return "Local runtime app proxy stopped; Bridge and system settings unchanged."

    def close_local_runtime(self):
        from .local_runtime_proxy import RuntimeProxyError
        try: self.runtime_session.close()
        except RuntimeProxyError: pass

    def account(self, path, expected):
        profile = self._account_profile(path, expected)
        try:
            return discover_account(profile)
        except (OSError, ValueError, RuntimeError, BridgeError, SystemExit):
            raise GuiError("Account refresh failed. Check TLS trust, credentials and Bridge connectivity.") from None

    def service_status(self):
        if not self._systemctl:
            return "unavailable"
        try:
            result = self._call([self._systemctl, "--no-ask-password", "--no-pager", "show",
                                 "--property=LoadState", "--property=ActiveState", SERVICE], 8)
            properties = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
            active = properties.get("ActiveState")
            if result.returncode or properties.get("LoadState") != "loaded":
                return "unavailable"
            return active if active in ("active", "inactive", "activating", "deactivating", "failed", "reloading") else "unknown"
        except (GuiError, ValueError, AttributeError):
            return "unknown"

    def dry_run(self, path):
        result = self._call([sys.executable, _ENTRYPOINT, "--profile", str(Path(path).expanduser().absolute()), "dry-run"], 20)
        # Never echo subprocess traceback/output; it may contain private config.
        if result.returncode:
            raise GuiError("Dry-run failed; check the profile or run tapik-linux dry-run in your terminal")
        return "Config/ruleset accepted. No network policy applied; authentication not tested."

    def service_action(self, action, *, confirmed=False):
        if confirmed is not True or action not in ("start", "stop"):
            raise GuiError("Explicit start/stop confirmation is required")
        if not self._systemctl:
            raise GuiError("systemd is unavailable; use the documented administrator CLI")
        result = self._call([self._systemctl, "--no-ask-password", action, SERVICE], 30)
        if result.returncode:
            raise GuiError("Service action denied or unavailable; administrator/service policy required")
        return "Service request accepted. Refresh status to check the actual tunnel and lock."

    def disconnect(self, *, confirmed=False):
        if confirmed is not True:
            raise GuiError("Explicit disconnect and lock-release confirmation is required")
        if os.geteuid() != 0:
            raise GuiError("Lock recovery requires administrator permission; stop the service or run sudo tapik-linux disconnect in your terminal")
        result = self._call([sys.executable, _ENTRYPOINT, "disconnect"], 30)
        if result.returncode:
            raise GuiError("Disconnect failed; inspect the administrator CLI status")
        return "Disconnect request accepted. Refresh status to verify network recovery."
