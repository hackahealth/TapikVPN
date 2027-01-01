"""New versions published in the GitHub repository (downloads/latest.json).

latest.json:
    {"version": "0.5.0", "notes": "...",
     "files": {"android": {"name": "...apk", "sha256": "...", "size": 123},
               "windows": {...}, "server": {...}}}

Filtered networks stall downloads rather than refuse them, so every mirror gets a short connect and first-byte
timeout, a download that slows to almost nothing moves on to the next mirror and continues from the bytes it
already has (HTTP Range), the mirror that worked last is tried first next time, and the address (CDN node) of a
host that completed a verified download is pinned in this program's own state (never in the system hosts file).
IPv4 is used by default (IPv6 paths are often broken here); TAPIK_UPDATE_IPV6=1 allows IPv6.
"""

import hashlib
import http.client
import json
import os
import socket
import ssl
import time
import urllib.parse
import urllib.request

from .protocol import parse_version
from . import signed_update, trust_state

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

CONNECT_TIMEOUT = 6.0        # TCP + TLS handshake
FIRST_BYTE_TIMEOUT = 10.0    # request sent -> response headers
READ_TIMEOUT = 15.0          # no byte at all for this long
STALL_WINDOW = 12.0          # seconds over which the rate is measured
STALL_RATE = 4 * 1024        # bytes/s below which the mirror counts as stalled
MAX_REDIRECTS = 5
MAX_IPS = 3                  # addresses tried per host
FORCE_IPV4 = os.environ.get("TAPIK_UPDATE_IPV6", "") not in ("1", "true", "yes")
STATE_PATH = os.environ.get("TAPIK_UPDATE_STATE") or os.path.join(
    os.path.expanduser("~"), ".tapikvpn", "update_state.json")


class UpdateError(Exception):
    pass


class Stalled(UpdateError):
    pass


# --------------------------------------------------------------------------- state (last mirror, pins)

def load_state(path=None):
    try:
        with open(path or STATE_PATH, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(state, path=None):
    path = path or STATE_PATH
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path + ".tmp", "w", encoding="utf-8") as f:
            json.dump(state, f)
        os.replace(path + ".tmp", path)
    except OSError:
        pass


def ordered_mirrors(mirrors=None, state=None):
    """The mirror that worked last comes first; the rest keep their order."""
    mirrors = list(mirrors or MIRRORS)
    last = (state or {}).get("mirror")
    if last in mirrors:
        mirrors.remove(last)
        mirrors.insert(0, last)
    return mirrors


def pinned(state, host):
    return ((state or {}).get("pins") or {}).get(host)


def pin(state, host, ip):
    pins = state.setdefault("pins", {})
    pins[host] = ip
    return state


def unpin(state, host):
    (state.get("pins") or {}).pop(host, None)
    return state


# --------------------------------------------------------------------------- connections

def host_addresses(host, port, pinned_ip=None, force_ipv4=None, resolver=socket.getaddrinfo):
    """Addresses to try for host: the pinned one first, then what DNS returns (IPv4 only by default)."""
    force_ipv4 = FORCE_IPV4 if force_ipv4 is None else force_ipv4
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in host else socket.AF_INET, host)
        return [host]
    except OSError:
        pass
    family = socket.AF_INET if force_ipv4 else socket.AF_UNSPEC
    ips = []
    if pinned_ip:
        ips.append(pinned_ip)
    try:
        for info in resolver(host, port, family, socket.SOCK_STREAM):
            ip = info[4][0]
            if ip not in ips:
                ips.append(ip)
    except OSError:
        if not ips:
            raise
    return ips[:MAX_IPS + (1 if pinned_ip else 0)]


class _Conn(http.client.HTTPConnection):
    """HTTP(S) to a chosen address, with the certificate checked for the URL's host."""

    def __init__(self, host, port, ip, tls, connect_timeout, context=None):
        super().__init__(host, port, timeout=connect_timeout)
        self.ip, self.tls, self.context = ip, tls, context

    def connect(self):
        sock = socket.create_connection((self.ip, self.port), self.timeout)
        if self.tls:
            ctx = self.context or ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=self.host)
        self.sock = sock


def _proxy_for(scheme, host):
    """(host, port) of the system/environment proxy for this URL, or None (Windows: the IE proxy setting,
    which points to the local Tapik client while connected, so updates then go through the tunnel)."""
    try:
        if urllib.request.proxy_bypass(host):
            return None
        proxy = urllib.request.getproxies().get(scheme)
    except Exception:
        return None
    if not proxy:
        return None
    parts = urllib.parse.urlsplit(proxy if "://" in proxy else "http://" + proxy)
    if parts.scheme not in ("http", "") or not parts.hostname:
        return None
    return parts.hostname, parts.port or 8080


class _ProxyConn(http.client.HTTPConnection):
    """HTTPS through an HTTP proxy (CONNECT), certificate checked for the URL's host."""

    def __init__(self, proxy, host, port, tls, connect_timeout, context=None):
        super().__init__(proxy[0], proxy[1], timeout=connect_timeout)
        self.target, self.tls, self.context, self.ip = (host, port), tls, context, None
        if tls:
            self.set_tunnel(host, port)

    def connect(self):
        super().connect()
        if self.tls:
            ctx = self.context or ssl.create_default_context()
            self.sock = ctx.wrap_socket(self.sock, server_hostname=self.target[0])


def _request(url, headers=None, state=None, connect_timeout=None, first_byte_timeout=None, context=None,
             force_ipv4=None):
    """GET url following redirects; returns (response, ip, final_url). Tries several addresses per host."""
    connect_timeout = connect_timeout or CONNECT_TIMEOUT
    first_byte_timeout = first_byte_timeout or FIRST_BYTE_TIMEOUT
    for _ in range(MAX_REDIRECTS + 1):
        parts = urllib.parse.urlsplit(url)
        tls = parts.scheme == "https"
        port = parts.port or (443 if tls else 80)
        host = parts.hostname
        path = (parts.path or "/") + (("?" + parts.query) if parts.query else "")
        last = None
        proxy = _proxy_for(parts.scheme, host)
        targets = [None] if proxy else host_addresses(host, port, pinned(state, host), force_ipv4)
        for ip in targets:
            if proxy:
                conn = _ProxyConn(proxy, host, port, tls, connect_timeout, context)
                if not tls:
                    path = url                    # plain HTTP through a proxy: absolute URL
            else:
                conn = _Conn(host, port, ip, tls, connect_timeout, context)
            try:
                conn.connect()
                conn.sock.settimeout(first_byte_timeout)
                hdrs = {"User-Agent": USER_AGENT, "Cache-Control": "no-cache", "Accept-Encoding": "identity"}
                hdrs.update(headers or {})
                if proxy and not tls:
                    hdrs["Host"] = parts.netloc
                conn.request("GET", path, headers=hdrs)
                response = conn.getresponse()
                break
            except (OSError, http.client.HTTPException) as error:
                last = error
                conn.close()
                if ip and state is not None and pinned(state, host) == ip:
                    unpin(state, host)          # the pinned node failed: forget it
        else:
            raise UpdateError(f"{host}: {last}")
        if response.status in (301, 302, 303, 307, 308) and response.getheader("Location"):
            url = urllib.parse.urljoin(url, response.getheader("Location"))
            conn.close()
            continue
        if response.status not in (200, 206):
            conn.close()
            raise UpdateError(f"{host}: HTTP {response.status}")
        response._tapik_conn = conn
        return response, ip, url
    raise UpdateError("too many redirects")


def _body_timeout(response, timeout):
    """Bound body reads on persistent connections.

    With HTTP/1.0 or Connection: close, http.client detaches its socket on
    getresponse(). The response still owns a socket file with the finite
    first-byte timeout set by _request before reading the headers. Retain it
    rather than dereference None or reach into private response internals.
    """
    sock = response._tapik_conn.sock
    if sock is not None:
        sock.settimeout(timeout)


def _close(response):
    try:
        response.close()
        response._tapik_conn.close()
    except Exception:
        pass


# --------------------------------------------------------------------------- manifest

def fetch_latest(timeout=15, mirrors=None, state_path=None, context=None):
    """The release manifest, or raises UpdateError."""
    try:
        trust = signed_update.load_trust()
        if trust is not None:
            trust_state.require_ready(trust)
    except signed_update.TrustError as error:
        raise UpdateError(str(error)) from error
    state = load_state(state_path)
    errors = []
    for base in ordered_mirrors(mirrors, state):
        try:
            filename = "latest.signed.json" if trust else "latest.json"
            response, _, _ = _request(base + f"{filename}?t={int(time.time())}", state=state,
                                      connect_timeout=min(timeout, CONNECT_TIMEOUT),
                                      first_byte_timeout=min(timeout, FIRST_BYTE_TIMEOUT), context=context)
            try:
                _body_timeout(response, min(timeout, READ_TIMEOUT))
                raw = response.read(signed_update.MAX_METADATA + 1)
                if trust:
                    data = trust_state.accept_discovery(raw, trust)
                    data["_signed_envelope"] = raw
                else:
                    data = json.loads(raw.decode("utf-8"))
            finally:
                _close(response)
            if isinstance(data, dict) and data.get("version") and isinstance(data.get("files"), dict):
                data["_base"] = base
                if state.get("mirror") != base:
                    state["mirror"] = base
                save_state(state, state_path)
                return data
            errors.append(f"{base.split('/')[2]}: not a release manifest")
        except Exception as error:  # network errors, filtering, bad JSON: try the next mirror
            errors.append(f"{base.split('/')[2]}: {error}")
    raise UpdateError("GitHub is not reachable (" + "; ".join(errors) + ")")


def _verified_manifest(manifest):
    try:
        trust = signed_update.load_trust()
    except signed_update.TrustError as error:
        raise UpdateError(str(error)) from error
    if trust is None:
        if "_signed_envelope" in manifest:
            raise UpdateError("signed update trust configuration removed")
        return None
    try:
        payload = trust_state.verify_current(manifest.get("_signed_envelope"), trust)
        if payload != {k: v for k, v in manifest.items() if k not in {"_base", "_signed_envelope"}}:
            raise signed_update.TrustError("release metadata changed after verification")
        return payload
    except signed_update.TrustError as error:
        raise UpdateError(str(error)) from error


def newer(manifest, current, platform):
    """File entry of `platform` when the manifest has a newer version than `current`, else None."""
    signed = _verified_manifest(manifest)
    entry = (manifest.get("files") or {}).get(platform)
    if signed:
        if not entry or signed_update.version_tuple(entry["version"]) <= signed_update.version_tuple(current):
            return None
        return entry
    if not entry or parse_version(entry.get("version") or manifest["version"]) <= parse_version(current):
        return None
    return entry


def publish_summary(manifest, done, server_version):
    """Panel text after publishing clients; names a newer Bridge only when the server file itself is newer."""
    text = f"Published {', '.join(done)}." if done else "Clients already up to date."
    server = newer(manifest, server_version, "server")
    if server:
        text += (f" A newer bridge server ({server.get('version') or manifest['version']}) is on GitHub: "
                 "downloads/ in the repository.")
    return text


# --------------------------------------------------------------------------- download

def _hash_file(path):
    digest, size = hashlib.sha256(), 0
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                digest.update(chunk)
                size += len(chunk)
    except FileNotFoundError:
        pass
    return digest, size


def _copy(response, f, digest, done, total, progress, stall_window, stall_rate, clock=time.monotonic, max_size=None):
    """Copy the body; raise Stalled when the rate over the last stall_window seconds is below stall_rate."""
    _body_timeout(response, READ_TIMEOUT)
    mark_t, mark_n = clock(), done
    while True:
        try:
            chunk = response.read1(64 * 1024)      # what has arrived, so a trickle is measured
        except (socket.timeout, TimeoutError):
            raise Stalled("no data")
        if not chunk:
            return done
        if max_size is not None and done + len(chunk) > max_size:
            raise UpdateError("artifact exceeds signed size")
        f.write(chunk)
        digest.update(chunk)
        done += len(chunk)
        if progress:
            progress(done, total)
        now = clock()
        if now - mark_t >= stall_window:
            if (done - mark_n) / (now - mark_t) < stall_rate:
                raise Stalled(f"{(done - mark_n) / (now - mark_t) / 1024:.1f} KB/s")
            mark_t, mark_n = now, done


def download(manifest, entry, dest_dir, progress=None, timeout=30, mirrors=None, state_path=None, context=None,
             stall_window=None, stall_rate=None):
    """Download one file of the manifest into dest_dir and check its SHA-256. Returns the path.

    A stalled or reset mirror is left for the next one, which continues from the bytes already received.
    """
    signed = _verified_manifest(manifest)
    if signed and signed["files"].get(entry.get("component")) != entry:
        raise UpdateError("artifact not present in trusted release")
    name = os.path.basename(entry["name"])
    os.makedirs(dest_dir, exist_ok=True)
    path = os.path.join(dest_dir, name)
    part = path + ".part"
    expected = str(entry.get("sha256", "")).lower()
    state = load_state(state_path)
    first = manifest.get("_base")
    bases = ([first] if first else []) + [m for m in ordered_mirrors(mirrors, state) if m != first]
    stall_window = STALL_WINDOW if stall_window is None else stall_window
    stall_rate = STALL_RATE if stall_rate is None else stall_rate
    last = None
    try:
        os.remove(part)            # never continue a file from an earlier, unrelated run
    except OSError:
        pass
    for attempt in range(2):       # a second round lets a mirror that reset once continue the file
        for base in bases:
            digest, have = _hash_file(part)
            headers = {"Range": f"bytes={have}-"} if have else None
            try:
                response, ip, final = _request(base + name, headers, state, context=context,
                                               first_byte_timeout=min(timeout, FIRST_BYTE_TIMEOUT))
            except Exception as error:
                last = error
                continue
            try:
                if have and response.status == 200:            # no Range support: start again
                    digest, have = hashlib.sha256(), 0
                    mode = "wb"
                else:
                    mode = "ab" if have else "wb"
                length = int(response.getheader("Content-Length") or 0)
                total = (have + length) if length else int(entry.get("size") or 0)
                with open(part, mode) as f:
                    _copy(response, f, digest, have, total, progress, stall_window, stall_rate,
                          max_size=entry["size"] if signed else None)
            except Exception as error:
                last = error
                continue
            finally:
                _close(response)
            if digest.hexdigest().lower() != expected or (signed and os.path.getsize(part) != entry["size"]):
                last = UpdateError(f"{name}: SHA-256 or signed size does not match (download damaged or changed)")
                try:
                    os.remove(part)
                except OSError:
                    pass
                continue
            if signed:
                _verified_manifest(manifest)  # including expiration during download
            os.replace(part, path)
            state["mirror"] = base
            if ip:                 # a node that delivered a verified file (not when a proxy fetched it)
                pin(state, urllib.parse.urlsplit(final).hostname, ip)
            save_state(state, state_path)
            return path
        if not os.path.exists(part):
            break
    try:
        os.remove(part)
    except OSError:
        pass
    raise UpdateError(f"download of {name} failed: {last}")


# --------------------------------------------------------------------------- hosts pin (Linux Bridge only)

HOSTS_BEGIN = "# tapik-pin begin (tapik_bridge admin hosts-pin)"
HOSTS_END = "# tapik-pin end"


def hosts_with_pins(text, pins):
    """/etc/hosts text with Tapik's pinned block replaced by pins ({host: ip}); empty pins removes the block."""
    lines, inside = [], False
    for line in text.splitlines():
        if line.strip() == HOSTS_BEGIN:
            inside = True
            continue
        if line.strip() == HOSTS_END:
            inside = False
            continue
        if not inside:
            lines.append(line)
    while lines and not lines[-1].strip():
        lines.pop()
    if pins:
        lines += ["", HOSTS_BEGIN] + [f"{ip} {host}" for host, ip in sorted(pins.items())] + [HOSTS_END]
    return "\n".join(lines) + "\n"
