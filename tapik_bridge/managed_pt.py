"""Linux-only, opt-in Tor PT v1 managed-helper capability; no route activation.

The helper is operator-installed and trusted code, not a sandboxed binary.
The outer PT never replaces Tapik's existing authenticated inner protocol.
"""
from __future__ import annotations

import dataclasses
import hashlib
import ipaddress
import os
import re
import selectors
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time

TRANSPORTS = frozenset({"obfs4", "webtunnel"})
MAX_BINARY = 128 * 1024 * 1024
MAX_LINE = 2048
MAX_STARTUP = 16 * 1024
MAX_LINES = 128
STARTUP_SECONDS = 8.0
CONNECT_SECONDS = 5.0
_KEY = re.compile(r"[a-zA-Z0-9_-]{1,64}\Z", re.ASCII)
_HEX = re.compile(r"[0-9a-f]{64}\Z")


class PTError(RuntimeError):
    """Sanitized failure; never includes child stdout, arguments or endpoints."""


@dataclasses.dataclass(frozen=True, repr=False)
class Endpoint:
    address: str
    port: int

    def __post_init__(self):
        try:
            if type(self.address) is not str or "%" in self.address:
                raise ValueError
            ip = ipaddress.ip_address(self.address)
            if (str(ip) != self.address or ip.is_unspecified or ip.is_multicast
                    or ip.is_link_local or (ip.version == 6 and ip.ipv4_mapped)
                    or type(self.port) is not int or not 1 <= self.port <= 65535
                    or (ip.version == 4 and int(ip) == 0xffffffff)):
                raise ValueError
        except ValueError:
            raise PTError("numeric unicast PT endpoint required") from None

    @property
    def ip(self):
        return ipaddress.ip_address(self.address)

    def spec(self):
        return f"[{self.address}]:{self.port}" if self.ip.version == 6 else f"{self.address}:{self.port}"


def _parse_endpoint(value):
    try:
        if value.startswith("["):
            host, port = value[1:].split("]:", 1)
            if ":" not in host:
                raise ValueError
        else:
            host, port = value.split(":", 1)
        if not re.fullmatch(r"[1-9][0-9]{0,4}", port):
            raise ValueError
        endpoint = Endpoint(host, int(port))
        if endpoint.spec() != value:
            raise ValueError
        return endpoint
    except (ValueError, PTError):
        raise PTError("invalid PT listener report") from None


def _argument_pairs(items):
    if type(items) is not tuple or len(items) > 16:
        raise PTError("invalid PT arguments")
    seen = set()
    result = []
    for pair in items:
        if type(pair) is not tuple or len(pair) != 2:
            raise PTError("invalid PT arguments")
        key, value = pair
        if (type(key) is not str or not _KEY.fullmatch(key) or key in seen
                or type(value) is not str or not 1 <= len(value) <= 250
                or any(not 33 <= ord(c) <= 126 for c in value)):
            raise PTError("invalid PT arguments")
        seen.add(key)
        result.append((key, value))
    return tuple(result)


def _escape(value, delimiters):
    return "".join(("\\" if c in delimiters else "") + c for c in value)


def _client_auth(items):
    # PT v1 per-connection args: escape \ = ; in key/value, concatenate with ;
    # as RFC1929 username/password (<=255 bytes per field).
    encoded = ";".join(f"{_escape(k, chr(92)+'=;')}={_escape(v, chr(92)+'=;')}"
                       for k, v in items).encode("ascii")
    if not encoded:
        return None
    if len(encoded) > 510:
        raise PTError("PT connection arguments exceed supported bound")
    return encoded[:255], encoded[255:] or b"\0"


@dataclasses.dataclass(frozen=True, repr=False)
class Profile:
    transport: str
    role: str
    executable: str
    sha256: str
    enabled: bool = False
    operator_authorized: bool = False
    peer: Endpoint | None = None
    bind: Endpoint | None = None
    inner: Endpoint | None = None
    arguments: tuple = ()

    def __post_init__(self):
        if (self.enabled is not True or self.operator_authorized is not True
                or type(self.transport) is not str or type(self.role) is not str
                or self.transport not in TRANSPORTS or self.role not in {"client", "server"}):
            raise PTError("explicit authorized PT profile required")
        if (type(self.executable) is not str or not os.path.isabs(self.executable)
                or "\0" in self.executable or type(self.sha256) is not str
                or not _HEX.fullmatch(self.sha256)):
            raise PTError("pinned absolute PT executable required")
        if self.role == "client":
            if type(self.peer) is not Endpoint or self.bind is not None or self.inner is not None:
                raise PTError("one authorized client peer required")
            _client_auth(_argument_pairs(self.arguments))
        else:
            if (self.peer is not None or type(self.bind) is not Endpoint
                    or type(self.inner) is not Endpoint or not self.inner.ip.is_loopback
                    or self.bind == self.inner):
                raise PTError("explicit server bind and separate loopback authenticated inner service required")
            _argument_pairs(self.arguments)


def _open_verified(profile):
    # Linux proc-fd execution pins the opened executable inode against path swaps.
    # Same-UID/root mutation of a trusted file is outside this trust boundary.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    try:
        fd = os.open(profile.executable, flags)
    except OSError:
        raise PTError("PT executable unavailable") from None
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid not in (0, os.geteuid())
                or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH | stat.S_ISUID | stat.S_ISGID)
                or not st.st_mode & stat.S_IXUSR or not 1 <= st.st_size <= MAX_BINARY):
            raise PTError("PT executable permissions or size refused")
        digest = hashlib.sha256()
        total = 0
        while chunk := os.read(fd, 64 * 1024):
            total += len(chunk)
            if total > MAX_BINARY:
                raise PTError("PT executable exceeds bound")
            digest.update(chunk)
        after = os.fstat(fd)
        if (total != st.st_size or after.st_size != st.st_size or after.st_mtime_ns != st.st_mtime_ns
                or digest.hexdigest() != profile.sha256):
            raise PTError("PT executable integrity check failed")
        os.lseek(fd, 0, os.SEEK_SET)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _env(profile, state):
    # No inherited proxy/credentials/LD_* vars; no automatic upstream relay.
    env = {
        "PATH": "/usr/bin:/bin", "LANG": "C", "HOME": state, "TMPDIR": state,
        "TOR_PT_MANAGED_TRANSPORT_VER": "1", "TOR_PT_STATE_LOCATION": state,
        "TOR_PT_EXIT_ON_STDIN_CLOSE": "1",
    }
    if profile.role == "client":
        env["TOR_PT_CLIENT_TRANSPORTS"] = profile.transport
    else:
        env.update({
            "TOR_PT_SERVER_TRANSPORTS": profile.transport,
            "TOR_PT_SERVER_BINDADDR": f"{profile.transport}-{profile.bind.spec()}",
            "TOR_PT_ORPORT": profile.inner.spec(),
            "TOR_PT_EXTENDED_SERVER_PORT": "",
        })
        if profile.arguments:
            env["TOR_PT_SERVER_TRANSPORT_OPTIONS"] = ";".join(
                f"{profile.transport}:{_escape(k+'='+v, chr(92)+':;')}"
                for k, v in profile.arguments)
    return env


class _Parser:
    """Bounded, strict supported subset of PT v1 startup IPC."""
    def __init__(self, profile):
        self.profile = profile
        self.version = False
        self.method = None
        self.args = ()
        self.lines = 0
        self.done = False

    def line(self, raw):
        self.lines += 1
        if (self.lines > MAX_LINES or not raw or len(raw) > MAX_LINE
                or any(not 32 <= c <= 126 for c in raw)):
            raise PTError("malformed PT startup")
        fields = raw.decode("ascii").split(" ")
        name = fields[0]
        if name in {"VERSION-ERROR", "ENV-ERROR", "PROXY-ERROR", "CMETHOD-ERROR", "SMETHOD-ERROR"}:
            raise PTError("PT helper refused initialization")
        if name == "VERSION":
            if self.version or fields != ["VERSION", "1"]:
                raise PTError("unsupported PT protocol version")
            self.version = True
            return
        if name in {"CMETHOD", "SMETHOD", "CMETHODS", "SMETHODS", "PROXY"}:
            if not self.version or self.done:
                raise PTError("unexpected PT initialization sequence")
            if self.profile.role == "client" and name == "CMETHOD":
                if self.method is not None or len(fields) != 4 or fields[1:3] != [self.profile.transport, "socks5"]:
                    raise PTError("unsupported PT client method")
                method = _parse_endpoint(fields[3])
                if not method.ip.is_loopback:
                    raise PTError("PT client listener must be loopback")
                self.method = method
                return
            if self.profile.role == "server" and name == "SMETHOD":
                if self.method is not None or len(fields) not in (3, 4) or fields[1] != self.profile.transport:
                    raise PTError("unsupported PT server method")
                self.method = _parse_endpoint(fields[2])
                if self.method != self.profile.bind:
                    raise PTError("PT server listener differs from authorization")
                if len(fields) == 4:
                    if not fields[3].startswith("ARGS:"):
                        raise PTError("unsupported PT server options")
                    # Conservative unescaped ARGS subset; no raw diagnostic logging.
                    rawpairs = fields[3][5:].split(",")
                    if any("\\" in s or "=" not in s for s in rawpairs):
                        raise PTError("unsupported PT server arguments")
                    self.args = _argument_pairs(tuple(tuple(s.split("=", 1)) for s in rawpairs))
                return
            expected = "CMETHODS" if self.profile.role == "client" else "SMETHODS"
            if name == expected and fields == [expected, "DONE"] and self.method is not None:
                self.done = True
                return
            raise PTError("unexpected PT startup method")
        # Spec requires ignoring unknown keywords; known LOG/STATUS and unknown
        # diagnostics are bounded and discarded, never included in exceptions.
        if not re.fullmatch(r"[a-zA-Z0-9_-]+", name, re.ASCII):
            raise PTError("malformed PT startup keyword")


def _remaining(deadline):
    value = deadline - time.monotonic()
    if value <= 0:
        raise PTError("PT operation timed out")
    return value


def _read_startup(proc, parser, deadline):
    total = 0
    pending = b""
    with selectors.DefaultSelector() as selector:
        selector.register(proc.stdout, selectors.EVENT_READ)
        while not parser.done:
            if proc.poll() is not None or not selector.select(_remaining(deadline)):
                raise PTError("PT startup incomplete")
            chunk = os.read(proc.stdout.fileno(), 4096)
            total += len(chunk)
            if not chunk or total > MAX_STARTUP:
                raise PTError("PT startup output exceeded bound or closed")
            pending += chunk
            while b"\n" in pending:
                line, pending = pending.split(b"\n", 1)
                parser.line(line)
            if len(pending) > MAX_LINE:
                raise PTError("PT startup line exceeded bound")
        if pending:
            # Only complete startup records accepted; don't lose a partial method.
            raise PTError("unexpected partial PT startup output")


def _send(sock, data, deadline):
    sock.settimeout(_remaining(deadline))
    sock.sendall(data)


def _recv(sock, n, deadline):
    result = bytearray()
    while len(result) < n:
        sock.settimeout(_remaining(deadline))
        b = sock.recv(n - len(result))
        if not b:
            raise PTError("PT SOCKS reply incomplete")
        result.extend(b)
    return bytes(result)


def _socks(session, sock, deadline):
    auth = _client_auth(session.profile.arguments)
    method = 2 if auth else 0
    _send(sock, bytes((5, 1, method)), deadline)
    if _recv(sock, 2, deadline) != bytes((5, method)):
        raise PTError("PT SOCKS authentication method refused")
    if auth:
        user, password = auth
        _send(sock, b"\x01" + bytes((len(user),)) + user + bytes((len(password),)) + password, deadline)
        if _recv(sock, 2, deadline) != b"\x01\x00":
            raise PTError("PT SOCKS argument negotiation refused")
    peer = session.profile.peer
    _send(sock, b"\x05\x01\x00" + bytes((1 if peer.ip.version == 4 else 4,)) +
          peer.ip.packed + peer.port.to_bytes(2, "big"), deadline)
    response = _recv(sock, 4, deadline)
    if response[:3] != b"\x05\x00\x00":
        raise PTError("PT peer connection refused")
    # Bound reply fields; don't resolve or connect the reported BND.ADDR.
    if response[3] == 1:
        _recv(sock, 4 + 2, deadline)
    elif response[3] == 4:
        _recv(sock, 16 + 2, deadline)
    else:
        raise PTError("unsupported PT SOCKS address reply")


class Session:
    """One operator-authorized startup and at most one authenticated client stream."""
    def __init__(self, profile, proc, state, parser):
        self.profile = profile
        self._proc = proc
        self._state = state
        self._method = parser.method
        self._server_args = parser.args
        self._closed = False
        self._claimed = False
        self._lock = threading.Lock()
        self._stream = None
        self._runtime_failed = threading.Event()
        self._drainer = threading.Thread(target=self._drain, daemon=True, name="managed-pt-output")
        self._drainer.start()

    def _drain(self):
        # Constant-memory diagnostics, no raw logs. A repeated startup/error
        # message or malformed runtime record invalidates the capability.
        pending = b""
        invalid = False
        try:
            while chunk := os.read(self._proc.stdout.fileno(), 4096):
                pending += chunk
                while b"\n" in pending:
                    line, pending = pending.split(b"\n", 1)
                    keyword = line.split(b" ", 1)[0]
                    if (not line or len(line) > MAX_LINE or any(not 32 <= c <= 126 for c in line)
                            or not re.fullmatch(rb"[a-zA-Z0-9_-]+", keyword)
                            or keyword in {b"VERSION", b"VERSION-ERROR", b"ENV-ERROR", b"PROXY", b"PROXY-ERROR",
                                           b"CMETHOD", b"CMETHODS", b"CMETHOD-ERROR", b"SMETHOD", b"SMETHODS", b"SMETHOD-ERROR"}):
                        invalid = True
                        break
                if invalid or len(pending) > MAX_LINE:
                    invalid = True
                    break
        except (OSError, ValueError):
            invalid = True
        # EOF also signals an unavailable managed helper. Do not signal a
        # potentially recycled process group from a reader thread.
        self._runtime_failed.set()
        with self._lock:
            if self._stream is not None:
                _close_stream(self._stream)

    @property
    def available(self):
        return not self._closed and not self._runtime_failed.is_set() and self._proc.poll() is None

    def server_capability(self):
        if self.profile.role != "server" or not self.available:
            raise PTError("PT server unavailable")
        # Only explicitly requested local administration can retrieve generated
        # connection arguments. Do not log, publish or import into route profiles.
        return self._method, self._server_args

    def connect_authenticated(self, authenticate):
        """Single approved peer only; existing Tapik inner authenticator mandatory.

        authenticate(socket, exact_peer, deadline) is trusted internal code,
        expected to perform existing TLS/mTLS/HMAC identity checks, returning
        that authenticated socket (possibly SSL-wrapped). No default callback.
        This capability is not wired to the current Tapik transport.
        """
        if not callable(authenticate) or self.profile.role != "client":
            raise PTError("explicit inner authentication required")
        with self._lock:
            if self._claimed or not self.available:
                raise PTError("PT session unavailable or consumed")
            self._claimed = True
        deadline = time.monotonic() + CONNECT_SECONDS
        sock = None
        secured = None
        try:
            method = self._method
            sock = socket.socket(socket.AF_INET6 if method.ip.version == 6 else socket.AF_INET, socket.SOCK_STREAM)
            with self._lock:
                if not self.available:
                    raise PTError("PT session unavailable")
                self._stream = sock
            sock.settimeout(_remaining(deadline))
            sock.connect((method.address, method.port))
            _socks(self, sock, deadline)
            sock.settimeout(_remaining(deadline))
            expected_socket_peer = sock.getpeername()
            secured = authenticate(sock, self.profile.peer, deadline)
            _remaining(deadline)
            if (not isinstance(secured, socket.socket) or secured.fileno() < 0
                    or secured.getpeername() != expected_socket_peer):
                raise PTError("PT inner authentication refused")
            with self._lock:
                if not self.available:
                    raise PTError("PT session unavailable")
                self._stream = secured
            return secured
        except Exception:
            for candidate in (secured, sock):
                if isinstance(candidate, socket.socket):
                    _close_stream(candidate)
            self.close()
            raise PTError("PT authenticated connection failed") from None

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if self._stream is not None:
                _close_stream(self._stream)
        _stop(self._proc)
        self._drainer.join(timeout=0.5)
        self._state.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def _close_stream(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()


def _stop(proc):
    if proc.stdin:
        proc.stdin.close()
    # Signal the new group only while the managed leader is known alive.
    # A leader which already exited/reaped must not cause us to signal a
    # potentially reused PID/group. Trusted helpers honor stdin close;
    # real deployment still needs cgroup/job containment of descendants.
    try:
        proc.wait(timeout=0.5)
    except subprocess.TimeoutExpired:
        for sig in (signal.SIGTERM, signal.SIGKILL):
            if proc.poll() is not None:
                break
            try:
                os.killpg(proc.pid, sig)
            except ProcessLookupError:
                break
            try:
                proc.wait(timeout=0.5)
                break
            except subprocess.TimeoutExpired:
                pass
    try:
        proc.wait(timeout=0.5)
    finally:
        if proc.stdout:
            proc.stdout.close()


def start(profile):
    """Start one trusted PT capability; disabled/unavailable platforms fail closed."""
    if (sys.platform != "linux" or not os.path.isdir("/proc/self/fd")
            or type(profile) is not Profile):
        raise PTError("managed PT Linux capability unavailable")
    state = tempfile.TemporaryDirectory(prefix="tapik-pt-")
    proc = None
    fd = None
    try:
        fd = _open_verified(profile)
        executable = f"/proc/self/fd/{fd}"
        # Absolute verified descriptor execution; no shell/launcher arguments.
        proc = subprocess.Popen([executable], executable=executable, stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env=_env(profile, state.name), cwd=state.name, bufsize=0,
                                start_new_session=True, close_fds=True, pass_fds=(fd,))
        os.close(fd)
        fd = None
        parser = _Parser(profile)
        _read_startup(proc, parser, time.monotonic() + STARTUP_SECONDS)
        if proc.poll() is not None:
            raise PTError("PT helper exited after startup")
        return Session(profile, proc, state, parser)
    except BaseException as exc:
        if fd is not None:
            os.close(fd)
        try:
            if proc is not None:
                _stop(proc)
        finally:
            state.cleanup()
        if isinstance(exc, PTError):
            raise
        if not isinstance(exc, Exception):
            raise
        raise PTError("PT helper startup failed") from None
